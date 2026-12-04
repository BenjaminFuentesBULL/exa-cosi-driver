//go:build lab

// Package lab is the acceptance and security suite of the driver against a
// real S3DS (EXAScaler S3 Data Services on Lustre).
//
// The driver runs in-process (no Kubernetes needed: Secrets and COSI Bucket
// objects are served by a stub) and every check then attacks S3DS directly
// with each identity involved: tenant root users, driver sub-users, another
// tenant, anonymous callers and revoked keys.
//
// Without LAB_TARGET=real the suite runs against the in-memory fake S3DS: this
// only validates the harness itself. Checks that depend on real S3DS features
// are skipped in that mode. See README.md for the configuration.
package lab

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/fake"
)

// creds are the keys of one S3DS user.
type creds struct {
	AK, SK string
}

// tenant is one S3DS root user, exposed to the driver as one BucketClass.
type tenant struct {
	Name   string // "A" or "B"
	Root   creds
	Secret string // name of the root user Secret in the kube stub
	// Optional file-system expectations (Lustre).
	BucketDir      string // S3DS path sent as x-ddn-specified-directory
	BucketDirLocal string // the same directory as mounted on the test host
	FSUID          string // expected owner uid of files in that directory
}

// labEnv is the suite configuration, read from LAB_* variables.
type labEnv struct {
	Target   string // "real" or "fake"
	S3, Mgmt string
	Region   string
	CAPEM    []byte
	Insecure bool

	A, B tenant

	Prefix           string        // bucket name prefix, unique per run
	ForeignDirectory string        // a path outside tenant A's fspaths
	Quota            bool          // run quota enforcement checks
	Slow             bool          // run slow checks (policy size limit)
	RevokeGrace      time.Duration // max time for revoked keys to stop working
	ManyGrants       int           // parallel grants in concurrency checks
	ReportPath       string

	HTTP *http.Client
	Fake *fake.Server // fake mode only
}

var env *labEnv

func TestMain(m *testing.M) {
	var err error
	env, err = loadEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "lab configuration:", err)
		os.Exit(2)
	}
	fmt.Fprintf(os.Stderr, "lab target=%s s3=%s mgmt=%s region=%s prefix=%s\n", env.Target, env.S3, env.Mgmt, env.Region, env.Prefix)
	code := m.Run()
	if env.Fake != nil {
		env.Fake.Close()
	}
	if err := writeReport(env.ReportPath); err != nil {
		fmt.Fprintln(os.Stderr, "write report:", err)
	} else {
		fmt.Fprintln(os.Stderr, "report:", env.ReportPath)
	}
	os.Exit(code)
}

func loadEnv() (*labEnv, error) {
	e := &labEnv{
		Target:      strings.ToLower(getenv("LAB_TARGET", "fake")),
		Region:      getenv("LAB_REGION", "lab"),
		Prefix:      "cosilab-" + randHex(3),
		Quota:       getenv("LAB_QUOTA", "") == "1",
		Slow:        getenv("LAB_SLOW", "") == "1",
		RevokeGrace: 30 * time.Second,
		ManyGrants:  12,
		ReportPath:  getenv("LAB_REPORT", "lab-report.md"),
	}
	if v := os.Getenv("LAB_REVOKE_GRACE"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("LAB_REVOKE_GRACE: %w", err)
		}
		e.RevokeGrace = d
	}
	if v := os.Getenv("LAB_MANY_GRANTS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 2 {
			return nil, fmt.Errorf("LAB_MANY_GRANTS must be an integer >= 2")
		}
		e.ManyGrants = n
	}
	e.A = tenant{Name: "A", Secret: "tenant-a-root"}
	e.B = tenant{Name: "B", Secret: "tenant-b-root"}

	switch e.Target {
	case "fake":
		e.Fake = fake.New()
		e.S3, e.Mgmt = e.Fake.URL, e.Fake.URL
		e.A.Root = creds{"AKIALABROOTA00000001", randHex(20)}
		e.B.Root = creds{"AKIALABROOTB00000001", randHex(20)}
		e.Fake.AddRootUserWithKeys("lab-root-a", e.A.Root.AK, e.A.Root.SK)
		e.Fake.AddRootUserWithKeys("lab-root-b", e.B.Root.AK, e.B.Root.SK)
	case "real":
		var missing []string
		need := func(name string) string {
			v := os.Getenv(name)
			if v == "" {
				missing = append(missing, name)
			}
			return v
		}
		e.S3 = need("LAB_S3_ENDPOINT")
		e.Mgmt = need("LAB_MGMT_ENDPOINT")
		e.Region = need("LAB_REGION")
		e.A.Root = creds{need("LAB_A_ACCESS_KEY"), need("LAB_A_SECRET_KEY")}
		e.B.Root = creds{need("LAB_B_ACCESS_KEY"), need("LAB_B_SECRET_KEY")}
		if len(missing) > 0 {
			return nil, fmt.Errorf("LAB_TARGET=real needs %s", strings.Join(missing, ", "))
		}
		if e.A.Root.AK == e.B.Root.AK {
			return nil, fmt.Errorf("tenants A and B must be two different S3DS root users")
		}
		e.A.BucketDir = os.Getenv("LAB_A_BUCKET_DIRECTORY")
		e.A.BucketDirLocal = os.Getenv("LAB_A_BUCKET_DIRECTORY_LOCAL")
		e.A.FSUID = os.Getenv("LAB_A_FSUID")
		e.B.BucketDir = os.Getenv("LAB_B_BUCKET_DIRECTORY")
		e.B.BucketDirLocal = os.Getenv("LAB_B_BUCKET_DIRECTORY_LOCAL")
		e.B.FSUID = os.Getenv("LAB_B_FSUID")
		e.ForeignDirectory = os.Getenv("LAB_FOREIGN_DIRECTORY")
	default:
		return nil, fmt.Errorf("LAB_TARGET must be fake or real, got %q", e.Target)
	}

	if p := os.Getenv("LAB_CA_FILE"); p != "" {
		pem, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("LAB_CA_FILE: %w", err)
		}
		e.CAPEM = pem
	}
	if v := os.Getenv("LAB_INSECURE_SKIP_VERIFY"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("LAB_INSECURE_SKIP_VERIFY: %w", err)
		}
		e.Insecure = b
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: e.Insecure} //nolint:gosec // lab opt-in
	if len(e.CAPEM) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(e.CAPEM) {
			return nil, fmt.Errorf("LAB_CA_FILE: no PEM certificate found")
		}
		tlsCfg.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	e.HTTP = &http.Client{Transport: tr, Timeout: 60 * time.Second}

	register(e.A.Root.SK)
	register(e.B.Root.SK)
	return e, nil
}

// realOnly skips a check that needs a behaviour the fake does not model.
func realOnly(t *testing.T, why string) {
	t.Helper()
	if env.Target != "real" {
		t.Skip("real S3DS only: " + why)
	}
}

func isHTTPS(endpoint string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && u.Scheme == "https"
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// ---- secrets registry and driver log capture --------------------------------

var (
	secretsMu sync.Mutex
	secrets   = map[string]bool{}

	logBuf syncBuffer
	logger = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	errMu     sync.Mutex
	errorSeen []string // every error string returned by the driver
)

// register records a secret key that must never appear in logs or errors.
func register(secret string) {
	if secret == "" {
		return
	}
	secretsMu.Lock()
	secrets[secret] = true
	secretsMu.Unlock()
}

func recordErr(err error) {
	if err == nil {
		return
	}
	errMu.Lock()
	errorSeen = append(errorSeen, err.Error())
	errMu.Unlock()
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if os.Getenv("LAB_VERBOSE") == "1" {
		_, _ = os.Stderr.Write(p)
	}
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// ---- report -----------------------------------------------------------------

type result struct {
	ID, Title, Area string
	Status          string
	Notes, Findings []string
	Duration        time.Duration
}

var (
	repMu   sync.Mutex
	results []*result
	byTest  = map[string]*result{}
)

// check declares the check run by t. Its status is set when t finishes.
func check(t *testing.T, id, area, title string) {
	t.Helper()
	r := &result{ID: id, Title: title, Area: area}
	start := time.Now()
	repMu.Lock()
	results = append(results, r)
	byTest[t.Name()] = r
	repMu.Unlock()
	t.Cleanup(func() {
		repMu.Lock()
		defer repMu.Unlock()
		r.Duration = time.Since(start)
		switch {
		case t.Skipped():
			r.Status = "SKIP"
		case t.Failed():
			r.Status = "FAIL"
		default:
			r.Status = "PASS"
		}
	})
}

func current(t *testing.T) *result {
	repMu.Lock()
	defer repMu.Unlock()
	name := t.Name()
	for {
		if r := byTest[name]; r != nil {
			return r
		}
		i := strings.LastIndex(name, "/")
		if i < 0 {
			return nil
		}
		name = name[:i]
	}
}

// note records an observation in the report (S3DS behaviour worth knowing).
func note(t *testing.T, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	t.Log("NOTE: " + msg)
	if r := current(t); r != nil {
		repMu.Lock()
		r.Notes = append(r.Notes, msg)
		repMu.Unlock()
	}
}

// finding records a weakness that does not fail the check but must be
// discussed (design limit, risky S3DS behaviour, missing hardening).
func finding(t *testing.T, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	t.Log("FINDING: " + msg)
	if r := current(t); r != nil {
		repMu.Lock()
		r.Findings = append(r.Findings, msg)
		repMu.Unlock()
	}
}

func writeReport(path string) error {
	repMu.Lock()
	defer repMu.Unlock()
	sort.SliceStable(results, func(i, j int) bool { return results[i].ID < results[j].ID })
	count := map[string]int{}
	nFindings := 0
	for _, r := range results {
		count[r.Status]++
		nFindings += len(r.Findings)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# exa-cosi-driver lab report\n\n")
	fmt.Fprintf(&b, "| | |\n|---|---|\n")
	fmt.Fprintf(&b, "| Date | %s |\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "| Target | %s |\n", env.Target)
	fmt.Fprintf(&b, "| S3 endpoint | `%s` |\n| Mgmt endpoint | `%s` |\n| Region | `%s` |\n", env.S3, env.Mgmt, env.Region)
	fmt.Fprintf(&b, "| Tenant A root | `%s` |\n| Tenant B root | `%s` |\n", env.A.Root.AK, env.B.Root.AK)
	fmt.Fprintf(&b, "| Run prefix | `%s` |\n", env.Prefix)
	fmt.Fprintf(&b, "| Result | %d PASS, %d FAIL, %d SKIP, %d findings |\n\n", count["PASS"], count["FAIL"], count["SKIP"], nFindings)
	if env.Target != "real" {
		b.WriteString("> Fake target: this run only validates the harness, not S3DS.\n\n")
	}

	b.WriteString("## Results\n\n| ID | Area | Check | Status | Time |\n|---|---|---|---|---|\n")
	for _, r := range results {
		st := r.Status
		if st == "" {
			st = "?"
		}
		if len(r.Findings) > 0 && st == "PASS" {
			st = "PASS (finding)"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.ID, r.Area, r.Title, st, r.Duration.Round(time.Millisecond))
	}

	b.WriteString("\n## Findings\n\n")
	if nFindings == 0 {
		b.WriteString("None.\n")
	}
	for _, r := range results {
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "- **%s** %s: %s\n", r.ID, r.Title, f)
		}
	}

	b.WriteString("\n## Observations\n\n")
	for _, r := range results {
		if len(r.Notes) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s %s\n\n", r.ID, r.Title)
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
		b.WriteString("\n")
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

//go:build lab

package lab

import (
	"os"
	"strings"
	"testing"
)

// Z01 runs last (file order): it scans everything the driver logged and every
// error it returned during the run for any secret key seen in the run.
func TestZ01_NoSecretsInLogsOrErrors(t *testing.T) {
	check(t, "Z01", "Hygiene", "No secret key appears in driver logs or gRPC errors")
	logs := logBuf.String()
	errMu.Lock()
	errs := strings.Join(errorSeen, "\n")
	errMu.Unlock()
	secretsMu.Lock()
	defer secretsMu.Unlock()
	for s := range secrets {
		if strings.Contains(logs, s) {
			t.Errorf("SECURITY: a secret key (%s...) appears in driver logs", s[:4])
		}
		if strings.Contains(errs, s) {
			t.Errorf("SECURITY: a secret key (%s...) appears in a driver error", s[:4])
		}
	}
	note(t, "%d secrets checked against %d log bytes and %d errors", len(secrets), len(logs), strings.Count(errs, "\n")+1)
	if p := os.Getenv("LAB_DRIVER_LOG"); p != "" {
		_ = os.WriteFile(p, []byte(logs), 0o600)
	}
}

// Z02: leftovers of earlier runs (only objects this suite creates: bucket
// prefix "cosilab-", sub-user tags "cosi-ba-lab-" and "lab-").
func TestZ02_Leftovers(t *testing.T) {
	check(t, "Z02", "Hygiene", "Cleanup of leftovers from interrupted runs (LAB_CLEANUP=1)")
	if os.Getenv("LAB_CLEANUP") != "1" {
		t.Skip("set LAB_CLEANUP=1 to delete leftovers of earlier runs")
	}
	realOnly(t, "ListBuckets")
	ctx := ctxT(t)
	for _, tn := range []tenant{env.A, env.B} {
		out, err := s3c(tn.Root).ListBuckets(ctx, nil)
		if err != nil {
			t.Fatalf("list buckets of %s: %v", tn.Name, err)
		}
		for _, b := range out.Buckets {
			if n := *b.Name; strings.HasPrefix(n, "cosilab-") {
				purgeBucket(t, tn.Root, n)
				note(t, "tenant %s: removed bucket %s", tn.Name, n)
			}
		}
		for ak, u := range subUsers(t, tn.Root) {
			if strings.HasPrefix(u.Tag, "cosi-ba-lab-") || strings.HasPrefix(u.Tag, "lab-") {
				dropSubUser(tn.Root, ak)
				note(t, "tenant %s: removed sub-user %s (%s)", tn.Name, ak, u.Tag)
			}
		}
	}
}

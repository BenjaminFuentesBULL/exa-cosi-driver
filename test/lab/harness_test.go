//go:build lab

package lab

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/driver"
	"github.com/DDNStorage/exa-cosi-driver/internal/kube"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/mgmt"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/s3api"
)

const ns = "lab"

// ---- Kubernetes stub ----------------------------------------------------------

// kubeStub serves the root user Secrets and the COSI Bucket parameters the
// driver reads, without a Kubernetes cluster.
type kubeStub struct {
	mu      sync.Mutex
	secrets map[string]map[string][]byte
	buckets map[string]map[string]string
}

var stub = newKubeStub()

func newKubeStub() *kubeStub {
	return &kubeStub{secrets: map[string]map[string][]byte{}, buckets: map[string]map[string]string{}}
}

func (k *kubeStub) Secret(_ context.Context, namespace, name string) (map[string][]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if s, ok := k.secrets[namespace+"/"+name]; ok {
		return s, nil
	}
	return nil, fmt.Errorf("secret %s/%s: %w", namespace, name, kube.ErrNotFound)
}

func (k *kubeStub) BucketParameters(_ context.Context, _, bucketID string) (map[string]string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if p, ok := k.buckets[bucketID]; ok {
		return p, nil
	}
	return nil, fmt.Errorf("COSI Bucket %q: %w", bucketID, kube.ErrNotFound)
}

// ClassParameters plays the BucketClasses of the driver: one per tenant.
func (k *kubeStub) ClassParameters(context.Context, string) ([]map[string]string, error) {
	return []map[string]string{classParams(env.A, nil), classParams(env.B, nil)}, nil
}

func (k *kubeStub) setSecret(name string, data map[string][]byte) {
	k.mu.Lock()
	k.secrets[ns+"/"+name] = data
	k.mu.Unlock()
}

// setBucket plays the COSI Bucket object: grant and revoke read its parameters.
func (k *kubeStub) setBucket(id string, params map[string]string) {
	k.mu.Lock()
	k.buckets[id] = params
	k.mu.Unlock()
}

func (k *kubeStub) dropBucket(id string) {
	k.mu.Lock()
	delete(k.buckets, id)
	k.mu.Unlock()
}

func init() {
	// Secrets are filled lazily: env is only known in TestMain.
	stubInit = func() {
		stub.setSecret(env.A.Secret, map[string][]byte{"accessKey": []byte(env.A.Root.AK), "secretKey": []byte(env.A.Root.SK)})
		stub.setSecret(env.B.Secret, map[string][]byte{"accessKey": []byte(env.B.Root.AK), "secretKey": []byte(env.B.Root.SK)})
		if len(env.CAPEM) > 0 {
			stub.setSecret("lab-ca", map[string][]byte{driver.CASecretKey: env.CAPEM})
		}
	}
}

var (
	stubInit func()
	stubOnce sync.Once
)

// newDriver returns a driver instance wired to the stub. Each instance has its
// own per-bucket locks, like a separate driver process.
func newDriver(opts ...driver.Option) *driver.Driver {
	stubOnce.Do(stubInit)
	return driver.New(stub, logger, opts...)
}

// classParams returns BucketClass parameters for tenant tn plus extra.
func classParams(tn tenant, extra map[string]string) map[string]string {
	p := map[string]string{
		config.KeyS3Endpoint:              env.S3,
		config.KeyMgmtEndpoint:            env.Mgmt,
		config.KeyRegion:                  env.Region,
		config.KeyRootUserSecretName:      tn.Secret,
		config.KeyRootUserSecretNamespace: ns,
	}
	if len(env.CAPEM) > 0 {
		p[config.KeyTLSCASecretName] = "lab-ca"
		p[config.KeyTLSCASecretNamespace] = ns
	}
	if env.Insecure {
		p[config.KeyInsecureSkipVerify] = "true"
	}
	for k, v := range extra {
		if v == "" {
			delete(p, k)
		} else {
			p[k] = v
		}
	}
	return p
}

// ---- names --------------------------------------------------------------------

var seq atomic.Int64

// bucketName returns a fresh bucket name for this run.
func bucketName(tag string) string {
	return fmt.Sprintf("%s-%s-%d", env.Prefix, strings.ToLower(tag), seq.Add(1))
}

// accountName returns a fresh COSI account name ("ba-<...>", as the sidecar).
func accountName() string {
	return fmt.Sprintf("ba-lab-%s-%d", strings.TrimPrefix(env.Prefix, "cosilab-"), seq.Add(1))
}

// ---- S3 and management clients ------------------------------------------------

func s3c(c creds) *s3.Client {
	return s3.NewFromConfig(aws.Config{
		Region:                     env.Region,
		Credentials:                credentials.NewStaticCredentialsProvider(c.AK, c.SK, ""),
		HTTPClient:                 env.HTTP,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		RetryMaxAttempts:           1,
	}, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(env.S3)
		o.UsePathStyle = true
	})
}

func mg(c creds) *mgmt.Client { return mgmt.New(env.Mgmt, c.AK, c.SK, env.HTTP) }

// mgmtRaw calls the management API directly. c may be nil (no auth).
func mgmtRaw(ctx context.Context, c *creds, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(env.Mgmt, "/")+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if c != nil {
		req.SetBasicAuth(c.AK, c.SK)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := env.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

// anon sends an unsigned S3 request.
func anon(ctx context.Context, method, path string, body []byte) (int, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(env.S3, "/")+path, rd)
	if err != nil {
		return 0, err
	}
	resp, err := env.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// ---- driver wrappers --------------------------------------------------------------

// access is a granted BucketAccess.
type access struct {
	Bucket, Account string
	creds
}

func createBucket(ctx context.Context, d *driver.Driver, name string, params map[string]string) error {
	stub.setBucket(name, params)
	_, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: name, Parameters: params})
	recordErr(err)
	return err
}

func deleteBucket(ctx context.Context, d *driver.Driver, name string, params map[string]string) error {
	_, err := d.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: name, DeleteContext: params})
	recordErr(err)
	return err
}

func grant(ctx context.Context, d *driver.Driver, bucket, account string, mode config.AccessMode) (access, error) {
	resp, err := d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
		BucketId: bucket, Name: account, AuthenticationType: cosi.AuthenticationType_Key,
		Parameters: map[string]string{config.KeyAccessMode: string(mode)},
	})
	recordErr(err)
	if err != nil {
		return access{}, err
	}
	s := resp.GetCredentials()["s3"].GetSecrets()
	a := access{Bucket: bucket, Account: account, creds: creds{s["accessKeyID"], s["accessSecretKey"]}}
	register(a.SK)
	if a.AK != resp.GetAccountId() {
		return a, fmt.Errorf("account_id %q differs from accessKeyID %q", resp.GetAccountId(), a.AK)
	}
	return a, nil
}

func revoke(ctx context.Context, d *driver.Driver, bucket, accountID string) error {
	_, err := d.DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{BucketId: bucket, AccountId: accountID})
	recordErr(err)
	return err
}

// mustBucket creates a bucket for tn through the driver and removes it (with
// all its content) when the test ends.
func mustBucket(t *testing.T, d *driver.Driver, tn tenant, tag string, extra map[string]string) (string, map[string]string) {
	t.Helper()
	name := bucketName(tag)
	params := classParams(tn, extra)
	// Registered first: a create that fails half-way may leave the bucket.
	t.Cleanup(func() { purgeBucket(t, tn.Root, name) })
	if err := createBucket(ctxT(t), d, name, params); err != nil {
		t.Fatalf("create bucket %s: %v", name, err)
	}
	return name, params
}

// mustGrant grants access and removes the sub-user when the test ends.
func mustGrant(t *testing.T, d *driver.Driver, tn tenant, bucket string, mode config.AccessMode) access {
	t.Helper()
	a, err := grant(ctxT(t), d, bucket, accountName(), mode)
	if err != nil {
		t.Fatalf("grant %s on %s: %v", mode, bucket, err)
	}
	t.Cleanup(func() { dropSubUser(tn.Root, a.AK) })
	return a
}

// rawBucket creates a bucket directly as root user c (outside the driver).
func rawBucket(t *testing.T, c creds, tag string) string {
	t.Helper()
	name := bucketName(tag)
	if _, err := s3c(c).CreateBucket(ctxT(t), &s3.CreateBucketInput{Bucket: aws.String(name)}); err != nil {
		t.Fatalf("create bucket %s directly: %v", name, err)
	}
	t.Cleanup(func() { purgeBucket(t, c, name) })
	return name
}

// rawSubUser creates a sub-user of root c directly (outside the driver).
func rawSubUser(t *testing.T, root creds, tag string) mgmt.AccessKey {
	t.Helper()
	u, err := mg(root).CreateSubUser(ctxT(t), tag)
	if err != nil {
		t.Fatalf("create sub-user %q directly: %v", tag, err)
	}
	register(u.SecretKey)
	t.Cleanup(func() { dropSubUser(root, u.AccessKey) })
	return u
}

// ---- cleanup (best effort, never fails a test) -----------------------------------

func purgeBucket(t *testing.T, owner creds, name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cli := s3c(owner)
	if _, err := cli.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(name)}); err != nil {
		return
	}
	if env.Target == "real" {
		ups, err := cli.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(name)})
		if err == nil {
			for _, u := range ups.Uploads {
				_, _ = cli.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: aws.String(name), Key: u.Key, UploadId: u.UploadId})
			}
		}
		for range 50 {
			vers, err := cli.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(name)})
			if err != nil || (len(vers.Versions) == 0 && len(vers.DeleteMarkers) == 0) {
				break
			}
			for _, v := range vers.Versions {
				_, _ = cli.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(name), Key: v.Key, VersionId: v.VersionId})
			}
			for _, m := range vers.DeleteMarkers {
				_, _ = cli.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(name), Key: m.Key, VersionId: m.VersionId})
			}
		}
	}
	for range 50 {
		objs, err := cli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(name)})
		if err != nil || len(objs.Contents) == 0 {
			break
		}
		for _, o := range objs.Contents {
			_, _ = cli.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(name), Key: o.Key})
		}
	}
	_, _ = cli.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: aws.String(name)})
	_ = mg(owner).ClearBucketQuota(ctx, name)
	if _, err := cli.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(name)}); err != nil {
		t.Logf("cleanup: bucket %s not deleted: %v", name, err)
	}
	stub.dropBucket(name)
}

func dropSubUser(root creds, accessKey string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	m := mg(root)
	_ = m.SetEnabled(ctx, accessKey, false)
	_ = m.Delete(ctx, accessKey)
}

// ---- probes and assertions ----------------------------------------------------------

// errCode describes an error for the report: S3 code, HTTP status, or text.
func errCode(err error) string {
	if err == nil {
		return "ok"
	}
	if c := s3api.Code(err); c != "" {
		return c
	}
	if s := s3api.HTTPStatus(err); s != 0 {
		return fmt.Sprintf("HTTP %d", s)
	}
	var apiErr *mgmt.APIError
	if errors.As(err, &apiErr) {
		return fmt.Sprintf("HTTP %d", apiErr.Status)
	}
	if st, ok := status.FromError(err); ok && st.Code() != codes.Unknown {
		return st.Code().String()
	}
	msg := err.Error()
	if len(msg) > 120 {
		msg = msg[:120] + "..."
	}
	return msg
}

// mustDeny fails the check if the operation succeeded. Any error counts as a
// refusal; the error code is noted when it is not a plain access denial.
func mustDeny(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("SECURITY: %s succeeded, it must be refused", what)
		return
	}
	code := errCode(err)
	switch code {
	case "AccessDenied", "InvalidAccessKeyId", "Forbidden", "HTTP 401", "HTTP 403", "SignatureDoesNotMatch":
		t.Logf("denied as expected: %s (%s)", what, code)
	default:
		note(t, "%s refused with %s (not a plain AccessDenied)", what, code)
	}
}

func mustOK(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", what, err)
	}
}

func wantCode(t *testing.T, what string, err error, want codes.Code) {
	t.Helper()
	if got := status.Code(err); got != want {
		t.Errorf("%s: want gRPC %s, got %s (%v)", what, want, got, err)
	}
}

func put(ctx context.Context, c creds, bucket, key, body string) error {
	_, err := s3c(c).PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(key), Body: strings.NewReader(body)})
	return err
}

func get(ctx context.Context, c creds, bucket, key string) (string, error) {
	out, err := s3c(c).GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	if err != nil {
		return "", err
	}
	defer out.Body.Close()
	b, err := io.ReadAll(out.Body)
	return string(b), err
}

func del(ctx context.Context, c creds, bucket, key string) error {
	_, err := s3c(c).DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	return err
}

func list(ctx context.Context, c creds, bucket string) ([]string, error) {
	out, err := s3c(c).ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket)})
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, o := range out.Contents {
		keys = append(keys, aws.ToString(o.Key))
	}
	return keys, nil
}

func head(ctx context.Context, c creds, bucket string) error {
	_, err := s3c(c).HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)})
	return err
}

func bucketExists(ctx context.Context, owner creds, bucket string) bool {
	return head(ctx, owner, bucket) == nil
}

// policyOf returns the bucket policy as seen by the owner ("" if none).
func policyOf(t *testing.T, owner creds, bucket string) string {
	t.Helper()
	out, err := s3c(owner).GetBucketPolicy(ctxT(t), &s3.GetBucketPolicyInput{Bucket: aws.String(bucket)})
	if err != nil {
		if s3api.HasCode(err, "NoSuchBucketPolicy") {
			return ""
		}
		t.Fatalf("read policy of %s as owner: %v", bucket, err)
	}
	return aws.ToString(out.Policy)
}

// statementSids returns the Sids of the bucket policy statements.
func statementSids(t *testing.T, owner creds, bucket string) []string {
	t.Helper()
	raw := policyOf(t, owner, bucket)
	if raw == "" {
		return nil
	}
	var doc struct {
		Statement []struct {
			Sid string `json:"Sid"`
		} `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("policy of %s is not JSON: %v", bucket, err)
	}
	var sids []string
	for _, s := range doc.Statement {
		sids = append(sids, s.Sid)
	}
	return sids
}

// subUsers returns the root user's sub-users by accesskey.
func subUsers(t *testing.T, root creds) map[string]mgmt.AccessKey {
	t.Helper()
	keys, err := mg(root).List(ctxT(t))
	if err != nil {
		t.Fatalf("list users of %s: %v", root.AK, err)
	}
	out := map[string]mgmt.AccessKey{}
	for _, k := range keys {
		if k.AccessKey != root.AK {
			out[k.AccessKey] = k
		}
	}
	return out
}

func self(t *testing.T, root creds) mgmt.AccessKey {
	t.Helper()
	u, err := mg(root).Self(ctxT(t))
	if err != nil {
		t.Fatalf("read root user %s: %v", root.AK, err)
	}
	return u
}

// eventuallyDenied polls op until it fails or the grace period ends. It
// returns how long access survived.
func eventuallyDenied(t *testing.T, what string, op func() error) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		err := op()
		if err != nil {
			return time.Since(start)
		}
		if time.Since(start) > env.RevokeGrace {
			t.Errorf("SECURITY: %s still works %s after revoke", what, env.RevokeGrace)
			return time.Since(start)
		}
		time.Sleep(time.Second)
	}
}

func ownershipOf(t *testing.T, owner creds, bucket string) string {
	t.Helper()
	if env.Fake != nil {
		b, _ := env.Fake.Bucket(bucket)
		return b.Ownership
	}
	out, err := s3c(owner).GetBucketOwnershipControls(ctxT(t), &s3.GetBucketOwnershipControlsInput{Bucket: aws.String(bucket)})
	if err != nil {
		return "error: " + errCode(err)
	}
	if out.OwnershipControls == nil || len(out.OwnershipControls.Rules) == 0 {
		return ""
	}
	return string(out.OwnershipControls.Rules[0].ObjectOwnership)
}

// bogusCAPEM returns a self-signed CA that signed nothing S3DS serves.
func bogusCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "exa-cosi lab bogus CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

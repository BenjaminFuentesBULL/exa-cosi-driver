package driver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/kube"
	"github.com/DDNStorage/exa-cosi-driver/internal/policy"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/fake"
)

// fakeKube is an in-memory kube.Reader.
type fakeKube struct {
	mu      sync.Mutex
	secrets map[string]map[string][]byte
	buckets map[string]map[string]string // bucketID -> parameters
	classes []map[string]string          // BucketClass parameters
}

func (k *fakeKube) Secret(_ context.Context, ns, name string) (map[string][]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	s, ok := k.secrets[ns+"/"+name]
	if !ok {
		return nil, fmt.Errorf("secret %s/%s: %w", ns, name, kube.ErrNotFound)
	}
	return s, nil
}

func (k *fakeKube) BucketParameters(_ context.Context, driverName, bucketID string) (map[string]string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if driverName != Name {
		return nil, fmt.Errorf("unexpected driver %s", driverName)
	}
	p, ok := k.buckets[bucketID]
	if !ok {
		return nil, fmt.Errorf("bucket %s: %w", bucketID, kube.ErrNotFound)
	}
	return p, nil
}

func (k *fakeKube) ClassParameters(_ context.Context, driverName string) ([]map[string]string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if driverName != Name {
		return nil, fmt.Errorf("unexpected driver %s", driverName)
	}
	return slices.Clone(k.classes), nil
}

func (k *fakeKube) dropBucket(id string) {
	k.mu.Lock()
	delete(k.buckets, id)
	k.mu.Unlock()
}

type env struct {
	t      *testing.T
	s3ds   *fake.Server
	root   fake.User
	kube   *fakeKube
	driver *Driver
	params map[string]string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	srv := fake.New()
	t.Cleanup(srv.Close)
	root := srv.AddRootUser("tenant-a")
	k := &fakeKube{
		secrets: map[string]map[string][]byte{
			"s3ds/tenant-a": {"accessKey": []byte(root.AccessKey), "secretKey": []byte(root.SecretKey)},
		},
		buckets: map[string]map[string]string{},
	}
	e := &env{
		t:      t,
		s3ds:   srv,
		root:   root,
		kube:   k,
		driver: New(k, slog.New(slog.NewTextHandler(io.Discard, nil))),
		params: map[string]string{
			"s3Endpoint":              srv.URL,
			"mgmtEndpoint":            srv.URL,
			"region":                  "acme",
			"rootUserSecretName":      "tenant-a",
			"rootUserSecretNamespace": "s3ds",
		},
	}
	k.classes = []map[string]string{e.params}
	return e
}

func (e *env) bucketParams(extra map[string]string) map[string]string {
	p := maps.Clone(e.params)
	maps.Copy(p, extra)
	return p
}

// createBucket mimics the sidecar: create, then record the Bucket object with
// its parameters so grant/revoke can find them.
func (e *env) createBucket(name string, extra map[string]string) *cosi.DriverCreateBucketResponse {
	e.t.Helper()
	params := e.bucketParams(extra)
	resp, err := e.driver.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: name, Parameters: params})
	if err != nil {
		e.t.Fatalf("DriverCreateBucket(%s): %v", name, err)
	}
	e.kube.mu.Lock()
	e.kube.buckets[resp.BucketId] = params
	e.kube.mu.Unlock()
	return resp
}

func (e *env) grant(bucket, account string, bacParams map[string]string) (*cosi.DriverGrantBucketAccessResponse, error) {
	return e.driver.DriverGrantBucketAccess(context.Background(), &cosi.DriverGrantBucketAccessRequest{
		BucketId: bucket, Name: account, AuthenticationType: cosi.AuthenticationType_Key, Parameters: bacParams,
	})
}

func (e *env) revoke(bucket, accountID string) error {
	_, err := e.driver.DriverRevokeBucketAccess(context.Background(), &cosi.DriverRevokeBucketAccessRequest{BucketId: bucket, AccountId: accountID})
	return err
}

func (e *env) deleteBucket(bucket string, extra map[string]string) error {
	_, err := e.driver.DriverDeleteBucket(context.Background(), &cosi.DriverDeleteBucketRequest{BucketId: bucket, DeleteContext: e.bucketParams(extra)})
	return err
}

func (e *env) policyStatements(bucket string) []map[string]any {
	e.t.Helper()
	b, ok := e.s3ds.Bucket(bucket)
	if !ok {
		e.t.Fatalf("bucket %s missing", bucket)
	}
	if b.Policy == "" {
		return nil
	}
	var doc struct {
		Version   string           `json:"Version"`
		Statement []map[string]any `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(b.Policy), &doc); err != nil {
		e.t.Fatalf("policy: %v", err)
	}
	if doc.Version != policy.Version {
		e.t.Fatalf("policy version = %q", doc.Version)
	}
	return doc.Statement
}

func wantCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if got := status.Code(err); got != want {
		t.Fatalf("code = %s, want %s (err: %v)", got, want, err)
	}
}

func TestGetInfo(t *testing.T) {
	e := newEnv(t)
	resp, err := e.driver.DriverGetInfo(context.Background(), &cosi.DriverGetInfoRequest{})
	if err != nil || resp.Name != "exa.cosi.ddn.com" {
		t.Fatalf("DriverGetInfo = %v, %v", resp, err)
	}
}

func TestCreateBucket(t *testing.T) {
	e := newEnv(t)
	resp := e.createBucket("bucket-1", map[string]string{
		"bucketDirectory": "/exa/tenant-a",
		"quotaBlockHard":  "10G",
		"quotaInodeHard":  "100000",
		"versioning":      "Enabled",
	})
	if resp.BucketId != "bucket-1" {
		t.Fatalf("bucket id = %q", resp.BucketId)
	}
	s3 := resp.BucketInfo.GetS3()
	if s3 == nil || s3.Region != "acme" || s3.SignatureVersion != cosi.S3SignatureVersion_S3V4 {
		t.Fatalf("bucket info = %v", resp.BucketInfo)
	}
	b, _ := e.s3ds.Bucket("bucket-1")
	switch {
	case b.OwnerUUID != e.root.UUID:
		t.Errorf("owner = %s, want root %s", b.OwnerUUID, e.root.UUID)
	case b.Directory != "/exa/tenant-a":
		t.Errorf("directory = %q", b.Directory)
	case b.Ownership != "BucketOwnerEnforced":
		t.Errorf("ownership = %q", b.Ownership)
	case !b.Versioning:
		t.Errorf("versioning not enabled")
	case b.Quota == nil || b.Quota.BlockHard != "10G" || b.Quota.InodeHard != 100000:
		t.Errorf("quota = %+v", b.Quota)
	}

	// Retry is idempotent (BucketAlreadyOwnedByYou).
	e.createBucket("bucket-1", nil)
}

func TestCreateBucketOwnedByAnotherUserIsRefused(t *testing.T) {
	e := newEnv(t)
	other := e.s3ds.AddRootUser("tenant-b")
	e.s3ds.CreateBucketAs(other, "taken")
	_, err := e.driver.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "taken", Parameters: e.params})
	wantCode(t, err, codes.AlreadyExists)
}

func TestCreateBucketParameterErrors(t *testing.T) {
	e := newEnv(t)
	cases := map[string]map[string]string{
		"unknown key":       {"bogus": "x"},
		"quota half set":    {"quotaBlockHard": "10G"},
		"bad quota":         {"quotaBlockHard": "10GB", "quotaInodeHard": "1"},
		"relative dir":      {"bucketDirectory": "exa/a"},
		"bad ownership":     {"objectOwnership": "Owner"},
		"endpoint has path": {"s3Endpoint": "http://h/x"},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := e.driver.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "b", Parameters: e.bucketParams(extra)})
			wantCode(t, err, codes.InvalidArgument)
		})
	}
	missing := maps.Clone(e.params)
	delete(missing, "region")
	_, err := e.driver.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "b", Parameters: missing})
	wantCode(t, err, codes.InvalidArgument)
}

func TestCreateBucketMissingSecret(t *testing.T) {
	e := newEnv(t)
	_, err := e.driver.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{
		Name: "b", Parameters: e.bucketParams(map[string]string{"rootUserSecretName": "nope"}),
	})
	wantCode(t, err, codes.FailedPrecondition)
}

func TestCreateBucketWithSubUserCredentialsIsRefused(t *testing.T) {
	e := newEnv(t)
	sub := e.s3ds.AddSubUser(e.root, "manual")
	e.kube.secrets["s3ds/sub"] = map[string][]byte{"accessKey": []byte(sub.AccessKey), "secretKey": []byte(sub.SecretKey)}
	_, err := e.driver.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{
		Name: "b", Parameters: e.bucketParams(map[string]string{"rootUserSecretName": "sub"}),
	})
	// The management API rejects sub-users outright.
	wantCode(t, err, codes.PermissionDenied)
}

func TestGrantAndRevoke(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)

	resp, err := e.grant("bucket-1", "ba-111", nil)
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	creds := resp.Credentials["s3"].GetSecrets()
	sub, ok := e.s3ds.User(resp.AccountId)
	switch {
	case !ok:
		t.Fatalf("sub-user %s not created", resp.AccountId)
	case sub.Type != "SUB_USER" || sub.RootUUID != e.root.UUID || sub.Tag != "cosi-ba-111":
		t.Fatalf("unexpected user %+v", sub)
	case creds["accessKeyID"] != sub.AccessKey || creds["accessSecretKey"] != sub.SecretKey:
		t.Fatalf("credentials do not match the sub-user")
	case creds["endpoint"] != e.s3ds.URL || creds["region"] != "acme":
		t.Fatalf("endpoint/region = %q/%q", creds["endpoint"], creds["region"])
	}
	stmts := e.policyStatements("bucket-1")
	if len(stmts) != 1 || stmts[0]["Sid"] != policy.SidFor(sub.AccessKey) {
		t.Fatalf("statements = %v", stmts)
	}
	if got := stmts[0]["Action"].([]any); len(got) != len(policy.ActionsReadWrite) {
		t.Fatalf("actions = %v", got)
	}

	// Retry returns the same account, no duplicate user or statement.
	again, err := e.grant("bucket-1", "ba-111", nil)
	if err != nil || again.AccountId != resp.AccountId {
		t.Fatalf("retry grant = %v, %v", again, err)
	}
	if n := len(e.s3ds.SubUsers(e.root)); n != 1 {
		t.Fatalf("%d sub-users after retry", n)
	}
	if n := len(e.policyStatements("bucket-1")); n != 1 {
		t.Fatalf("%d statements after retry", n)
	}

	if err := e.revoke("bucket-1", resp.AccountId); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, ok := e.s3ds.User(resp.AccountId); ok {
		t.Fatalf("sub-user still exists after revoke")
	}
	if b, _ := e.s3ds.Bucket("bucket-1"); b.Policy != "" {
		t.Fatalf("policy not deleted after last revoke: %s", b.Policy)
	}
	// Revoke is idempotent.
	if err := e.revoke("bucket-1", resp.AccountId); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
}

func TestTwoGrantsShareOneBucket(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)

	var wg sync.WaitGroup
	results := make([]*cosi.DriverGrantBucketAccessResponse, 2)
	errs := make([]error, 2)
	for i, acct := range []string{"ba-aaa", "ba-bbb"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mode := map[string]string{"accessMode": "readwrite"}
			if i == 1 {
				mode["accessMode"] = "readonly"
			}
			results[i], errs[i] = e.grant("bucket-1", acct, mode)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("grant: %v", err)
		}
	}
	stmts := e.policyStatements("bucket-1")
	if len(stmts) != 2 {
		t.Fatalf("concurrent grants lost a statement: %v", stmts)
	}

	if err := e.revoke("bucket-1", results[0].AccountId); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	stmts = e.policyStatements("bucket-1")
	if len(stmts) != 1 || stmts[0]["Sid"] != policy.SidFor(results[1].AccountId) {
		t.Fatalf("wrong statement left: %v", stmts)
	}
	if got := stmts[0]["Action"].([]any); len(got) != len(policy.ActionsReadOnly) {
		t.Fatalf("readonly actions = %v", got)
	}
}

func TestGrantPreservesForeignStatements(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	// The bucket owner added its own statement outside COSI.
	foreign := `{"Version":"2008-10-17","Statement":[{"Sid":"OfficeRead","Effect":"Allow","Principal":{"DDN":["*"]},"Action":["s3:GetObject"],"Resource":"bucket-1","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}]}`
	putPolicy(t, e, "bucket-1", foreign)

	resp, err := e.grant("bucket-1", "ba-1", nil)
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	if n := len(e.policyStatements("bucket-1")); n != 2 {
		t.Fatalf("%d statements, want 2", n)
	}
	if err := e.revoke("bucket-1", resp.AccountId); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	stmts := e.policyStatements("bucket-1")
	if len(stmts) != 1 || stmts[0]["Sid"] != "OfficeRead" || stmts[0]["Condition"] == nil {
		t.Fatalf("foreign statement not preserved: %v", stmts)
	}
}

func putPolicy(t *testing.T, e *env, bucket, doc string) {
	t.Helper()
	be, err := e.driver.connect(context.Background(), mustConn(t, e.params))
	if err != nil {
		t.Fatal(err)
	}
	if err := be.s3.PutPolicy(context.Background(), bucket, []byte(doc)); err != nil {
		t.Fatalf("put policy: %v", err)
	}
}

func TestGrantRetryAfterPolicyFailure(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	// One transient 503 is absorbed by the SDK retries.
	e.s3ds.FailNext("PUT policy", 503)
	if _, err := e.grant("bucket-1", "ba-0", nil); err != nil {
		t.Fatalf("transient failure not retried: %v", err)
	}

	// A longer outage fails the call after the sub-user was created...
	e.s3ds.FailTimes("PUT policy", 503, 3)
	_, err := e.grant("bucket-1", "ba-1", nil)
	wantCode(t, err, codes.Unavailable)

	// ...and the sidecar retry reuses that sub-user.
	if _, err := e.grant("bucket-1", "ba-1", nil); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if n := len(e.s3ds.SubUsers(e.root)); n != 2 {
		t.Fatalf("%d sub-users after retry, want 2", n)
	}
	if n := len(e.policyStatements("bucket-1")); n != 2 {
		t.Fatalf("%d statements after retry, want 2", n)
	}
}

func TestGrantReEnablesDisabledSubUser(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	resp, err := e.grant("bucket-1", "ba-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a revoke interrupted after disabling the user.
	be, _ := e.driver.connect(context.Background(), mustConn(t, e.params))
	if err := be.mgmt.SetEnabled(context.Background(), resp.AccountId, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.grant("bucket-1", "ba-1", nil); err != nil {
		t.Fatal(err)
	}
	if u, _ := e.s3ds.User(resp.AccountId); !u.Enabled {
		t.Fatalf("sub-user not re-enabled")
	}
}

func TestGrantErrors(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)

	_, err := e.driver.DriverGrantBucketAccess(context.Background(), &cosi.DriverGrantBucketAccessRequest{
		BucketId: "bucket-1", Name: "ba-1", AuthenticationType: cosi.AuthenticationType_IAM,
	})
	wantCode(t, err, codes.InvalidArgument)

	_, err = e.grant("bucket-1", "ba-1", map[string]string{"s3Endpoint": "http://x"})
	wantCode(t, err, codes.InvalidArgument)

	_, err = e.grant("unknown-bucket", "ba-1", nil)
	wantCode(t, err, codes.FailedPrecondition)

	// The Bucket object exists but the S3DS bucket is gone.
	e.kube.buckets["vanished"] = e.params
	_, err = e.grant("vanished", "ba-1", nil)
	wantCode(t, err, codes.FailedPrecondition)

	// A tag clash with a user the driver does not own is never AlreadyExists
	// (that code crashes the v0.2.2 sidecar on grant).
	e.s3ds.AddSubUser(e.root, "cosi-ba-dup")
	e.s3ds.AddSubUser(e.root, "cosi-ba-dup")
	_, err = e.grant("bucket-1", "ba-dup", nil)
	wantCode(t, err, codes.FailedPrecondition)
}

func TestRevokeRefusesUsersNotCreatedByDriver(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	manual := e.s3ds.AddSubUser(e.root, "backup-job")

	wantCode(t, e.revoke("bucket-1", manual.AccessKey), codes.FailedPrecondition)
	wantCode(t, e.revoke("bucket-1", e.root.AccessKey), codes.FailedPrecondition)
	if _, ok := e.s3ds.User(manual.AccessKey); !ok {
		t.Fatalf("manual sub-user was deleted")
	}
}

// D08: keys must not outlive their bucket.
func TestDeleteBucketRefusedWhileGranted(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	resp, err := e.grant("bucket-1", "ba-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.deleteBucket("bucket-1", nil), codes.FailedPrecondition)

	// A statement whose sub-user no longer exists does not block deletion.
	gone := e.s3ds.AddSubUser(e.root, "cosi-gone")
	putPolicy(t, e, "bucket-1", `{"Version":"2008-10-17","Statement":[{"Sid":"cosiGONE","Effect":"Allow","Principal":{"DDN":["`+gone.UUID+`"]},"Action":["s3:GetObject"],"Resource":"bucket-1"}]}`)
	e.s3ds.DeleteUser(gone.AccessKey)
	if err := e.deleteBucket("bucket-1", nil); err != nil {
		t.Fatalf("delete with only a stale statement: %v", err)
	}
	// The sub-user still exists (its statement was overwritten above); revoke
	// still finds it through the Bucket object.
	if err := e.revoke("bucket-1", resp.AccountId); err != nil {
		t.Fatalf("revoke after bucket deletion: %v", err)
	}
	if _, ok := e.s3ds.User(resp.AccountId); ok {
		t.Fatalf("sub-user still exists")
	}
}

func TestRevokeWithoutBucketObject(t *testing.T) {
	for _, bucketGone := range []bool{false, true} {
		t.Run(fmt.Sprintf("bucketGone=%t", bucketGone), func(t *testing.T) {
			e := newEnv(t)
			e.createBucket("bucket-1", nil)
			resp, err := e.grant("bucket-1", "ba-1", nil)
			if err != nil {
				t.Fatal(err)
			}
			e.kube.dropBucket("bucket-1")
			if bucketGone {
				e.s3ds.RemoveBucket("bucket-1")
			}
			if err := e.revoke("bucket-1", resp.AccountId); err != nil {
				t.Fatalf("revoke without the COSI Bucket object: %v", err)
			}
			if _, ok := e.s3ds.User(resp.AccountId); ok {
				t.Fatalf("orphan sub-user %s still exists", resp.AccountId)
			}
			if !bucketGone && len(e.policyStatements("bucket-1")) != 0 {
				t.Fatalf("statement left in the bucket policy")
			}
			// Retry (sidecar) and unknown key: nothing to do, no error.
			if err := e.revoke("bucket-1", resp.AccountId); err != nil {
				t.Fatalf("revoke retry: %v", err)
			}
		})
	}
}

func TestRevokeWithoutBucketObjectRefusesForeignUsers(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	manual := e.s3ds.AddSubUser(e.root, "backup-job")
	e.kube.dropBucket("bucket-1")
	wantCode(t, e.revoke("bucket-1", manual.AccessKey), codes.FailedPrecondition)
	if _, ok := e.s3ds.User(manual.AccessKey); !ok {
		t.Fatalf("manual sub-user was deleted")
	}
}

func TestRevokeWithoutBucketObjectUnreachableClass(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	resp, err := e.grant("bucket-1", "ba-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.kube.dropBucket("bucket-1")
	e.kube.classes = append([]map[string]string{e.bucketParams(map[string]string{"rootUserSecretName": "missing"})}, e.kube.classes...)
	if err := e.revoke("bucket-1", resp.AccountId); err != nil {
		t.Fatalf("a broken class must not hide the class owning the sub-user: %v", err)
	}
	e.kube.classes = e.kube.classes[:1] // only the broken class left
	resp2, err := e.grant("bucket-1", "ba-2", nil)
	if err == nil {
		t.Fatalf("grant without Bucket object must fail, got %v", resp2)
	}
	other := e.s3ds.AddSubUser(e.root, "cosi-ba-x")
	if err := e.revoke("bucket-1", other.AccessKey); err == nil {
		t.Fatalf("an unsearchable class must make revoke retry, not report success")
	}
	if _, ok := e.s3ds.User(other.AccessKey); !ok {
		t.Fatalf("sub-user deleted")
	}
}

func TestDeleteBucket(t *testing.T) {
	e := newEnv(t)
	quota := map[string]string{"quotaBlockHard": "1G", "quotaInodeHard": "10"}
	e.createBucket("bucket-1", quota)
	e.s3ds.PutObject("bucket-1", "data.bin")

	err := e.deleteBucket("bucket-1", quota)
	wantCode(t, err, codes.FailedPrecondition)
	if !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("message = %v", err)
	}
	if _, ok := e.s3ds.Bucket("bucket-1"); !ok {
		t.Fatalf("non-empty bucket was deleted")
	}
	for _, c := range e.s3ds.Calls() {
		if c == "DELETE policy" || c == "DELETE quota" {
			t.Fatalf("settings were changed before the emptiness check: %s", c)
		}
	}

	e.createBucket("bucket-2", quota)
	g, err := e.grant("bucket-2", "ba-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	err = e.deleteBucket("bucket-2", quota)
	wantCode(t, err, codes.FailedPrecondition)
	if !strings.Contains(err.Error(), g.AccountId) || !strings.Contains(err.Error(), "BucketAccesses") {
		t.Fatalf("message must name the remaining access: %v", err)
	}
	if _, ok := e.s3ds.Bucket("bucket-2"); !ok {
		t.Fatalf("bucket deleted while access was still granted")
	}
	if err := e.revoke("bucket-2", g.AccountId); err != nil {
		t.Fatal(err)
	}
	if err := e.deleteBucket("bucket-2", quota); err != nil {
		t.Fatalf("delete empty bucket: %v", err)
	}
	if _, ok := e.s3ds.Bucket("bucket-2"); ok {
		t.Fatalf("bucket not deleted")
	}
	// Already gone: OK.
	if err := e.deleteBucket("bucket-2", quota); err != nil {
		t.Fatalf("delete missing bucket: %v", err)
	}
}

func TestDeleteBucketBackendErrorIsNotNotFound(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	e.s3ds.FailNext("GET list", 404)
	err := e.deleteBucket("bucket-1", nil)
	if status.Code(err) == codes.NotFound || err == nil {
		t.Fatalf("a backend 404 must not look like 'bucket already deleted': %v", err)
	}
}

func mustConn(t *testing.T, p map[string]string) *config.Connection {
	t.Helper()
	c, err := config.ParseConnection(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type failingLocker struct{}

func (failingLocker) Acquire(ctx context.Context, key string) (context.Context, func(), error) {
	return nil, nil, fmt.Errorf("waiting for lock %s: %w", key, context.DeadlineExceeded)
}

func TestSharedLockUnavailableChangesNothing(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	locked := New(e.kube, slog.New(slog.NewTextHandler(io.Discard, nil)), WithSharedLocker(failingLocker{}))
	_, err := locked.DriverGrantBucketAccess(context.Background(), &cosi.DriverGrantBucketAccessRequest{
		BucketId: "bucket-1", Name: "ba-1", AuthenticationType: cosi.AuthenticationType_Key,
	})
	wantCode(t, err, codes.DeadlineExceeded)
	if subs := e.s3ds.SubUsers(e.root); len(subs) != 0 {
		t.Fatalf("sub-user created without the lock: %v", subs)
	}
	if len(e.policyStatements("bucket-1")) != 0 {
		t.Fatalf("policy changed without the lock")
	}
	// The in-process lock was released: a driver without the shared lock proceeds.
	if _, err := e.grant("bucket-1", "ba-1", nil); err != nil {
		t.Fatal(err)
	}
}

// S3DS refuses versioning on buckets mapped onto an EXAScaler directory.
func TestCreateBucketVersioningRefused(t *testing.T) {
	e := newEnv(t)
	e.s3ds.FailNext("PUT versioning", 400)
	_, err := e.driver.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{
		Name: "bucket-1", Parameters: e.bucketParams(map[string]string{"versioning": "Enabled"}),
	})
	wantCode(t, err, codes.InvalidArgument)
	if !strings.Contains(err.Error(), "remove \"versioning\"") {
		t.Fatalf("message must tell how to fix the class: %v", err)
	}
}

// Another tool granted one of the root user's sub-users on the bucket, then
// that sub-user was deleted: S3DS now refuses any policy naming it. Grant and
// revoke drop that dead principal instead of failing forever, and keep every
// statement whose principals still exist.
func TestStaleForeignPrincipalDoesNotBlockGrantOrRevoke(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	resp, err := e.grant("bucket-1", "ba-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	cosiSid := policy.SidFor(resp.AccountId)

	gone := e.s3ds.AddSubUser(e.root, "platform-gone")
	live := e.s3ds.AddSubUser(e.root, "platform-live")
	other := e.s3ds.AddRootUser("tenant-b")
	stmts := e.policyStatements("bucket-1")
	if len(stmts) != 1 {
		t.Fatalf("%d statements before the foreign ones, want 1", len(stmts))
	}
	cosiStmt, _ := json.Marshal(stmts[0])
	putPolicy(t, e, "bucket-1", `{"Version":"2008-10-17","Statement":[`+string(cosiStmt)+`,`+
		`{"Sid":"bsqaiGONE","Effect":"Allow","Principal":{"DDN":["`+gone.UUID+`"]},"Action":["s3:GetObject"],"Resource":"bucket-1"},`+
		`{"Sid":"bsqaiMIXED","Effect":"Allow","Principal":{"DDN":["`+live.UUID+`","`+gone.UUID+`"]},"Action":["s3:GetObject"],"Resource":"bucket-1"},`+
		`{"Sid":"bsqaiLIVE","Effect":"Allow","Principal":{"DDN":["`+live.UUID+`"]},"Action":["s3:GetObject"],"Resource":"bucket-1"}]}`)
	e.s3ds.DeleteUser(gone.AccessKey)

	// A second grant on the bucket goes through.
	resp2, err := e.grant("bucket-1", "ba-2", nil)
	if err != nil {
		t.Fatalf("grant with a stale foreign principal: %v", err)
	}
	sids := map[string]bool{}
	for _, st := range e.policyStatements("bucket-1") {
		sids[st["Sid"].(string)] = true
		if st["Sid"] == "bsqaiMIXED" {
			if p := st["Principal"].(map[string]any)["DDN"].([]any); len(p) != 1 || p[0] != live.UUID {
				t.Fatalf("bsqaiMIXED principals = %v, want only the live user", p)
			}
		}
	}
	for _, want := range []string{cosiSid, policy.SidFor(resp2.AccountId), "bsqaiMIXED", "bsqaiLIVE"} {
		if !sids[want] {
			t.Fatalf("statement %s missing after grant: %v", want, sids)
		}
	}
	if sids["bsqaiGONE"] {
		t.Fatalf("statement of the deleted user kept: %v", sids)
	}

	// Same for revoke, which is where the platform got stuck.
	gone2 := e.s3ds.AddSubUser(e.root, "platform-gone-2")
	stmts = e.policyStatements("bucket-1")
	var parts []string
	for _, st := range stmts {
		raw, _ := json.Marshal(st)
		parts = append(parts, string(raw))
	}
	parts = append(parts, `{"Sid":"bsqaiGONE2","Effect":"Allow","Principal":{"DDN":["`+gone2.UUID+`"]},"Action":["s3:GetObject"],"Resource":"bucket-1"}`,
		`{"Sid":"tenantB","Effect":"Allow","Principal":{"DDN":["`+other.UUID+`"]},"Action":["s3:GetObject"],"Resource":"bucket-1"}`)
	putPolicy(t, e, "bucket-1", `{"Version":"2008-10-17","Statement":[`+strings.Join(parts, ",")+`]}`)
	e.s3ds.DeleteUser(gone2.AccessKey)

	if err := e.revoke("bucket-1", resp.AccountId); err != nil {
		t.Fatalf("revoke with a stale foreign principal: %v", err)
	}
	sids = map[string]bool{}
	for _, st := range e.policyStatements("bucket-1") {
		sids[st["Sid"].(string)] = true
	}
	if sids[cosiSid] || sids["bsqaiGONE2"] {
		t.Fatalf("revoked or stale statement kept: %v", sids)
	}
	if !sids[policy.SidFor(resp2.AccountId)] || !sids["bsqaiLIVE"] {
		t.Fatalf("live statements lost on revoke: %v", sids)
	}
	if _, ok := e.s3ds.User(resp.AccountId); ok {
		t.Fatalf("revoked sub-user still exists")
	}
}

// Statements naming live users, including users of another root user, are
// never touched while S3DS accepts the policy.
func TestLiveForeignPrincipalsAreKept(t *testing.T) {
	e := newEnv(t)
	e.createBucket("bucket-1", nil)
	other := e.s3ds.AddRootUser("tenant-b")
	putPolicy(t, e, "bucket-1", `{"Version":"2008-10-17","Statement":[{"Sid":"tenantB","Effect":"Allow","Principal":{"DDN":["`+other.UUID+`"]},"Action":["s3:GetObject"],"Resource":"bucket-1"}]}`)
	resp, err := e.grant("bucket-1", "ba-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.revoke("bucket-1", resp.AccountId); err != nil {
		t.Fatal(err)
	}
	if st := e.policyStatements("bucket-1"); len(st) != 1 || st[0]["Sid"] != "tenantB" {
		t.Fatalf("statements = %v, want only tenantB", st)
	}
}

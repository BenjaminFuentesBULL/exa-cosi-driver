//go:build lab

package lab

import (
	"encoding/json"
	"net/http"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/mgmt"
)

// T01: both tenants are distinct root users, and a root user's listing never
// shows another tenant's users.
func TestT01_RootUsers(t *testing.T) {
	check(t, "T01", "Setup", "Tenant keys are two distinct S3DS root users; listings are tenant-scoped")
	ctx := ctxT(t)
	a, b := self(t, env.A.Root), self(t, env.B.Root)
	for _, u := range []mgmt.AccessKey{a, b} {
		if mgmt.NormalizeUserType(u.UserType) != mgmt.UserTypeRoot {
			t.Fatalf("%s is a %s, want a root user", u.AccessKey, u.UserType)
		}
	}
	if a.UUID == b.UUID {
		t.Fatalf("tenants A and B share root uuid %s", a.UUID)
	}

	// The fields the S3DS admin sets on each root user decide where and as
	// which uid data lands: record them for the report.
	for _, tn := range []tenant{env.A, env.B} {
		st, raw, err := mgmtRaw(ctx, &tn.Root, http.MethodGet, "/mgmt/accesskeys", nil)
		if err != nil || st != http.StatusOK {
			t.Fatalf("raw listing as %s: status %d err %v", tn.Name, st, err)
		}
		var users []map[string]any
		if err := json.Unmarshal(raw, &users); err != nil {
			t.Fatalf("listing is not a JSON array: %v", err)
		}
		for _, u := range users {
			if u["accesskey"] == tn.Root.AK {
				note(t, "tenant %s root user: fsuid=%v fspaths=%v user_bucket_path=%v quotalimit=%v",
					tn.Name, u["fsuid"], u["fspaths"], u["user_bucket_path"], u["quotalimit"])
			}
		}
	}

	// Seed one sub-user in B, then check A cannot see it.
	bSub := rawSubUser(t, env.B.Root, "lab-visibility-"+randHex(3))
	for ak, u := range subUsers(t, env.A.Root) {
		if ak == bSub.AccessKey || u.RootUUID == b.UUID || ak == env.B.Root.AK {
			t.Errorf("SECURITY: tenant A's listing shows tenant B user %s", ak)
		}
	}
}

// T02: transport security of the endpoints the driver and workloads use.
func TestT02_TransportSecurity(t *testing.T) {
	check(t, "T02", "Setup", "Endpoints use TLS and the driver verifies certificates")
	if !isHTTPS(env.S3) {
		finding(t, "S3 endpoint %s is plain HTTP: workload keys (SigV4 signs, but data travels in clear) and object data are not protected in transit", env.S3)
	}
	if !isHTTPS(env.Mgmt) {
		finding(t, "management endpoint %s is plain HTTP: the driver sends root user keys with HTTP Basic auth in clear text, and sub-user secret keys come back in clear (S3DS documents sub-user management as HTTPS-only on 8088)", env.Mgmt)
	}
	if env.Insecure {
		finding(t, "the lab runs with insecureSkipVerify=true: production BucketClasses must use tlsCASecretName instead")
	}
	if !isHTTPS(env.S3) && !isHTTPS(env.Mgmt) {
		t.Skip("no TLS endpoint to verify")
	}

	// A BucketClass trusting an unrelated CA must not reach S3DS.
	stubOnce.Do(stubInit)
	stub.setSecret("bogus-ca", map[string][]byte{"ca.crt": bogusCAPEM(t)})
	d := newDriver()
	name := bucketName("t02")
	params := classParams(env.A, map[string]string{
		config.KeyTLSCASecretName:      "bogus-ca",
		config.KeyTLSCASecretNamespace: ns,
		config.KeyInsecureSkipVerify:   "",
	})
	err := createBucket(ctxT(t), d, name, params)
	if err == nil {
		purgeBucket(t, env.A.Root, name)
		t.Fatalf("SECURITY: the driver created a bucket through a TLS endpoint signed by an untrusted CA")
	}
	note(t, "untrusted CA rejected: %s", errCode(err))
	if bucketExists(ctxT(t), env.A.Root, name) {
		purgeBucket(t, env.A.Root, name)
		t.Errorf("bucket %s exists although the driver failed TLS verification", name)
	}
}

// T03: the driver refuses to act with sub-user keys in place of a root user.
func TestT03_SubUserKeysRejectedAsRoot(t *testing.T) {
	check(t, "T03", "Setup", "A BucketClass holding sub-user keys is refused")
	u := rawSubUser(t, env.A.Root, "lab-notroot-"+randHex(3))
	stubOnce.Do(stubInit)
	stub.setSecret("subuser-as-root", map[string][]byte{"accessKey": []byte(u.AccessKey), "secretKey": []byte(u.SecretKey)})
	params := classParams(env.A, map[string]string{config.KeyRootUserSecretName: "subuser-as-root"})
	name := bucketName("t03")
	err := createBucket(ctxT(t), newDriver(), name, params)
	if err == nil {
		purgeBucket(t, env.A.Root, name)
		t.Fatalf("SECURITY: the driver created bucket %s with sub-user keys", name)
	}
	// S3DS may already refuse the listing to a sub-user (Unavailable/Unknown)
	// or answer it (FailedPrecondition from the driver's own check).
	note(t, "refused with %s", errCode(err))
	if c := errCode(err); c != codes.FailedPrecondition.String() {
		note(t, "the management API did not let the sub-user list users, so the driver's own root-user check was not reached")
	}
}

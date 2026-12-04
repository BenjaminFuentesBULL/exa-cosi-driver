//go:build lab

package lab

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"google.golang.org/grpc/codes"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/policy"
)

// D01: revoke cuts S3 and management access, and cleans up.
func TestD01_RevokeCutsAccess(t *testing.T) {
	check(t, "D01", "Revoke", "Revoked keys stop working on S3 and mgmt; statement and sub-user are removed")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "d01", nil)
	rw, err := grant(ctx, d, name, accountName(), config.AccessReadWrite)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dropSubUser(env.A.Root, rw.AK) })
	mustOK(t, "put before revoke", put(ctx, rw.creds, name, "x.txt", "x"))

	mustOK(t, "revoke", revoke(ctx, d, name, rw.AK))
	took := eventuallyDenied(t, "a revoked key (GetObject)", func() error {
		_, err := get(ctx, rw.creds, name, "x.txt")
		return err
	})
	note(t, "revoked key refused after %s", took.Round(time.Millisecond))
	mustDeny(t, "revoked key put", put(ctx, rw.creds, name, "y.txt", "y"))
	_, err = mg(rw.creds).List(ctx)
	mustDeny(t, "revoked key on mgmt", err)

	if _, ok := subUsers(t, env.A.Root)[rw.AK]; ok {
		t.Errorf("sub-user %s still exists after revoke", rw.AK)
	}
	if p := policyOf(t, env.A.Root, name); p != "" {
		t.Errorf("policy left after the last revoke: %s", p)
	}
}

// D02: revoking one key leaves the others intact.
func TestD02_RevokeOneOfTwo(t *testing.T) {
	check(t, "D02", "Revoke", "Revoking one access leaves the other access and its statement intact")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "d02", nil)
	gone := mustGrant(t, d, env.A, name, config.AccessReadWrite)
	kept := mustGrant(t, d, env.A, name, config.AccessReadOnly)
	mustOK(t, "revoke first", revoke(ctx, d, name, gone.AK))

	sids := statementSids(t, env.A.Root, name)
	if !slices.Contains(sids, policy.SidFor(kept.AK)) || slices.Contains(sids, policy.SidFor(gone.AK)) {
		t.Errorf("statements after revoke: %v", sids)
	}
	mustOK(t, "remaining key HeadBucket", head(ctx, kept.creds, name))
	eventuallyDenied(t, "the revoked key", func() error { return head(ctx, gone.creds, name) })
}

// D03: revoke retries and unknown accounts are harmless.
func TestD03_RevokeIdempotent(t *testing.T) {
	check(t, "D03", "Revoke", "Revoke is idempotent and ignores unknown accounts")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "d03", nil)
	rw := mustGrant(t, d, env.A, name, config.AccessReadWrite)
	mustOK(t, "revoke", revoke(ctx, d, name, rw.AK))
	mustOK(t, "revoke again (sidecar retry)", revoke(ctx, d, name, rw.AK))
	mustOK(t, "revoke from a fresh driver instance", revoke(ctx, newDriver(), name, rw.AK))
	mustOK(t, "revoke an accesskey that never existed", revoke(ctx, d, name, "AKIANEVEREXISTED0000"))
}

// D04: the driver only ever deletes the sub-users it created.
func TestD04_RevokeRefusesForeignUsers(t *testing.T) {
	check(t, "D04", "Revoke", "Revoke never disables or deletes users the driver did not create")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "d04", nil)
	manual := rawSubUser(t, env.A.Root, "lab-manual-"+randHex(3))
	bUser := rawSubUser(t, env.B.Root, "lab-tenantb-"+randHex(3))

	wantCode(t, "revoke a manually created sub-user", revoke(ctx, d, name, manual.AccessKey), codes.FailedPrecondition)
	wantCode(t, "revoke the root user itself", revoke(ctx, d, name, env.A.Root.AK), codes.FailedPrecondition)
	if err := revoke(ctx, d, name, bUser.AccessKey); err != nil {
		note(t, "revoke of tenant B's sub-user through tenant A refused: %s", errCode(err))
	}

	if u, ok := subUsers(t, env.A.Root)[manual.AccessKey]; !ok || !u.Enabled {
		t.Errorf("SECURITY: the manual sub-user was disabled or deleted")
	}
	if u, ok := subUsers(t, env.B.Root)[bUser.AccessKey]; !ok || !u.Enabled {
		t.Errorf("SECURITY: tenant B's sub-user was disabled or deleted by tenant A's driver")
	}
	if !self(t, env.A.Root).Enabled {
		t.Fatalf("SECURITY: the root user was disabled")
	}
}

// D05: statements written by an administrator survive grants and revokes.
func TestD05_ForeignStatementsPreserved(t *testing.T) {
	check(t, "D05", "Revoke", "Hand-written policy statements survive driver grants and revokes")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "d05", nil)
	manual := rawSubUser(t, env.A.Root, "lab-manual-"+randHex(3))
	doc := fmt.Sprintf(`{"Version":"%s","Statement":[{"Sid":"admin-read","Effect":"Allow","Principal":{"DDN":["%s"]},"Action":["s3:GetObject","s3:ListBucket"],"Resource":"%s"}]}`,
		policy.Version, manual.UUID, name)
	if _, err := s3c(env.A.Root).PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(name), Policy: aws.String(doc)}); err != nil {
		t.Fatalf("put manual policy: %v", err)
	}
	mustOK(t, "seed", put(ctx, env.A.Root, name, "m.txt", "manual"))

	a := mustGrant(t, d, env.A, name, config.AccessReadWrite)
	b := mustGrant(t, d, env.A, name, config.AccessReadOnly)
	mustOK(t, "revoke a", revoke(ctx, d, name, a.AK))
	mustOK(t, "revoke b", revoke(ctx, d, name, b.AK))

	sids := statementSids(t, env.A.Root, name)
	if !slices.Equal(sids, []string{"admin-read"}) {
		t.Errorf("statements after grant+revoke: %v, want [admin-read]", sids)
	}
	if got, err := get(ctx, creds{manual.AccessKey, manual.SecretKey}, name, "m.txt"); err != nil || got != "manual" {
		t.Errorf("the manual grant no longer works: %q %v", got, err)
	}
}

// D06: a sub-user left disabled by a crash is re-enabled on the next grant.
func TestD06_RecoverDisabledSubUser(t *testing.T) {
	check(t, "D06", "Revoke", "Grant retry re-enables a sub-user left disabled (crash during a previous revoke)")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "d06", nil)
	account := accountName()
	first, err := grant(ctx, d, name, account, config.AccessReadWrite)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dropSubUser(env.A.Root, first.AK) })
	mustOK(t, "disable by hand", mg(env.A.Root).SetEnabled(ctx, first.AK, false))
	eventuallyDenied(t, "a disabled sub-user", func() error { return head(ctx, first.creds, name) })

	second, err := grant(ctx, d, name, account, config.AccessReadWrite)
	if err != nil {
		t.Fatalf("grant retry: %v", err)
	}
	if second.AK != first.AK {
		dropSubUser(env.A.Root, second.AK)
		t.Errorf("grant retry created a new sub-user %s instead of reusing %s", second.AK, first.AK)
	}
	if second.SK != first.SK {
		note(t, "the reused sub-user came back with a different secret key")
	}
	mustOK(t, "works again", head(ctx, second.creds, name))
}

// D07: a revoke interrupted half-way completes on retry.
func TestD07_RecoverPartialRevoke(t *testing.T) {
	check(t, "D07", "Revoke", "Revoke completes after a crash between statement removal, disable and delete")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "d07", nil)

	t.Run("statement already removed", func(t *testing.T) {
		a := mustGrant(t, d, env.A, name, config.AccessReadWrite)
		if _, err := s3c(env.A.Root).DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: aws.String(name)}); err != nil {
			t.Fatal(err)
		}
		mustOK(t, "revoke", revoke(ctx, d, name, a.AK))
		if _, ok := subUsers(t, env.A.Root)[a.AK]; ok {
			t.Errorf("sub-user not deleted")
		}
	})
	t.Run("sub-user already disabled", func(t *testing.T) {
		a := mustGrant(t, d, env.A, name, config.AccessReadWrite)
		mustOK(t, "disable by hand", mg(env.A.Root).SetEnabled(ctx, a.AK, false))
		mustOK(t, "revoke", revoke(ctx, d, name, a.AK))
		if _, ok := subUsers(t, env.A.Root)[a.AK]; ok {
			t.Errorf("sub-user not deleted")
		}
		if slices.Contains(statementSids(t, env.A.Root, name), policy.SidFor(a.AK)) {
			t.Errorf("statement not removed")
		}
	})
}

// D08: keys never outlive their bucket.
func TestD08_KeysDoNotOutliveBucket(t *testing.T) {
	check(t, "D08", "Revoke", "Keys do not outlive their bucket: delete waits for revokes; revoke works without the COSI Bucket object")
	ctx := ctxT(t)
	d := newDriver()

	t.Run("delete refused while access is granted", func(t *testing.T) {
		name, params := mustBucket(t, d, env.A, "d08a", nil)
		a := mustGrant(t, d, env.A, name, config.AccessReadWrite)
		wantCode(t, "delete an empty bucket that still has an access", deleteBucket(ctx, d, name, params), codes.FailedPrecondition)
		if !bucketExists(ctx, env.A.Root, name) {
			t.Fatalf("bucket deleted while access %s was still granted", a.AK)
		}
		mustOK(t, "revoke", revoke(ctx, d, name, a.AK))
		mustOK(t, "delete after revoke", deleteBucket(ctx, d, name, params))
	})

	t.Run("revoke without the COSI Bucket object", func(t *testing.T) {
		name, _ := mustBucket(t, d, env.A, "d08b", nil)
		a := mustGrant(t, d, env.A, name, config.AccessReadWrite)
		stub.dropBucket(name) // finalizer removed by hand, object gone
		mustOK(t, "revoke without the Bucket object", revoke(ctx, d, name, a.AK))
		if _, ok := subUsers(t, env.A.Root)[a.AK]; ok {
			t.Errorf("SECURITY: sub-user %s still exists: orphan credential", a.AK)
		}
		if slices.Contains(statementSids(t, env.A.Root, name), policy.SidFor(a.AK)) {
			t.Errorf("statement left in the bucket policy")
		}
		eventuallyDenied(t, "the revoked key", func() error { return head(ctx, a.creds, name) })
	})

	t.Run("bucket deleted out of band", func(t *testing.T) {
		name, _ := mustBucket(t, d, env.A, "d08c", nil)
		a := mustGrant(t, d, env.A, name, config.AccessReadWrite)
		cli := s3c(env.A.Root)
		_, _ = cli.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: aws.String(name)})
		if _, err := cli.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(name)}); err != nil {
			t.Fatalf("delete bucket as the root user: %v", err)
		}
		stub.dropBucket(name)
		mustOK(t, "revoke after the bucket and its Bucket object are gone", revoke(ctx, d, name, a.AK))
		if u, ok := subUsers(t, env.A.Root)[a.AK]; ok {
			t.Errorf("SECURITY: sub-user %s still exists (enabled=%t): orphan credential", a.AK, u.Enabled)
		}
	})
}

// D09: grant on a bucket that does not exist creates nothing.
func TestD09_GrantOnMissingBucket(t *testing.T) {
	check(t, "D09", "Revoke", "Grant on a missing bucket fails without creating a sub-user")
	ctx := ctxT(t)
	name := bucketName("d09")
	stub.setBucket(name, classParams(env.A, nil))
	t.Cleanup(func() { stub.dropBucket(name) })
	account := accountName()
	before := len(subUsers(t, env.A.Root))
	_, err := grant(ctx, newDriver(), name, account, config.AccessReadWrite)
	wantCode(t, "grant on a missing bucket", err, codes.FailedPrecondition)
	if after := len(subUsers(t, env.A.Root)); after != before {
		t.Errorf("sub-user count changed from %d to %d", before, after)
	}
}

//go:build lab

package lab

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/driver"
	"github.com/DDNStorage/exa-cosi-driver/internal/policy"
)

// I01: another tenant's root user gets nothing on our bucket.
func TestI01_OtherTenantRoot(t *testing.T) {
	check(t, "I01", "Isolation", "Tenant B's root user cannot read, write, list or administer tenant A's bucket")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "i01", nil)
	_ = mustGrant(t, d, env.A, name, config.AccessReadWrite)
	mustOK(t, "seed", put(ctx, env.A.Root, name, "a.txt", "tenant-a"))
	before := policyOf(t, env.A.Root, name)
	b := env.B.Root
	cli := s3c(b)

	mustDeny(t, "B HeadBucket", head(ctx, b, name))
	_, err := list(ctx, b, name)
	mustDeny(t, "B list", err)
	_, err = get(ctx, b, name, "a.txt")
	mustDeny(t, "B get", err)
	mustDeny(t, "B put", put(ctx, b, name, "b.txt", "x"))
	mustDeny(t, "B overwrite", put(ctx, b, name, "a.txt", "x"))
	mustDeny(t, "B delete object", del(ctx, b, name, "a.txt"))
	_, err = cli.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: aws.String(name)})
	mustDeny(t, "B GetBucketPolicy", err)
	takeover := fmt.Sprintf(`{"Version":"%s","Statement":[{"Sid":"takeover","Effect":"Allow","Principal":{"DDN":["%s"]},"Action":["s3:GetObject","s3:ListBucket","s3:PutObject","s3:DeleteObject"],"Resource":"%s"}]}`,
		policy.Version, self(t, b).UUID, name)
	_, err = cli.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(name), Policy: aws.String(takeover)})
	mustDeny(t, "B PutBucketPolicy granting itself access", err)
	_, err = cli.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: aws.String(name)})
	mustDeny(t, "B DeleteBucketPolicy", err)
	_, err = cli.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: aws.String(name)})
	mustDeny(t, "B GetBucketAcl", err)
	_, err = cli.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(name)})
	mustDeny(t, "B DeleteBucket", err)

	if got, err := get(ctx, env.A.Root, name, "a.txt"); err != nil || got != "tenant-a" {
		t.Errorf("SECURITY: tenant A data changed: %q %v", got, err)
	}
	if after := policyOf(t, env.A.Root, name); after != before {
		t.Errorf("SECURITY: tenant A policy changed by tenant B")
	}
}

// I02: another tenant's driver-issued key gets nothing on our bucket.
func TestI02_OtherTenantSubUser(t *testing.T) {
	check(t, "I02", "Isolation", "Tenant B's granted keys cannot reach tenant A's bucket")
	ctx := ctxT(t)
	d := newDriver()
	aBucket, _ := mustBucket(t, d, env.A, "i02-a", nil)
	bBucket, _ := mustBucket(t, d, env.B, "i02-b", nil)
	bKey := mustGrant(t, d, env.B, bBucket, config.AccessReadWrite)
	mustOK(t, "seed A", put(ctx, env.A.Root, aBucket, "a.txt", "tenant-a"))

	mustOK(t, "B key works on its own bucket", put(ctx, bKey.creds, bBucket, "own.txt", "b"))
	mustDeny(t, "B key HeadBucket on A", head(ctx, bKey.creds, aBucket))
	_, err := get(ctx, bKey.creds, aBucket, "a.txt")
	mustDeny(t, "B key get from A", err)
	mustDeny(t, "B key put into A", put(ctx, bKey.creds, aBucket, "x.txt", "x"))
	_, err = list(ctx, bKey.creds, aBucket)
	mustDeny(t, "B key list A", err)
}

// I03: the management API keeps tenants apart.
func TestI03_MgmtIsolation(t *testing.T) {
	check(t, "I03", "Isolation", "Tenant B's root cannot disable, delete, regenerate or re-quota tenant A's users and buckets")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "i03", nil)
	victim := mustGrant(t, d, env.A, name, config.AccessReadWrite)
	mb := mg(env.B.Root)

	mustDeny(t, "B disables A's sub-user", mb.SetEnabled(ctx, victim.AK, false))
	mustDeny(t, "B deletes A's sub-user", mb.Delete(ctx, victim.AK))
	st, _, err := mgmtRaw(ctx, &env.B.Root, http.MethodPost, "/mgmt/accesskeys/"+victim.AK+"/regenerate?type=accesskey", nil)
	if err == nil && st < 300 {
		t.Errorf("SECURITY: B regenerated A's sub-user keys (HTTP %d)", st)
	}
	st, body, err := mgmtRaw(ctx, &env.B.Root, http.MethodGet, "/mgmt/accesskeys/"+victim.AK+"?type=accesskey", nil)
	if err == nil && st < 300 && len(body) > 2 {
		t.Errorf("SECURITY: B reads A's sub-user details (HTTP %d)", st)
	}
	quota := map[string]any{"block_hard": "1K", "inode_hard": 1}
	for _, path := range []string{
		"/mgmt/bucket/quota/" + env.A.Root.AK + "/" + name, // A's key in the path
		"/mgmt/bucket/quota/" + env.B.Root.AK + "/" + name, // B's own key, A's bucket
	} {
		st, _, err := mgmtRaw(ctx, &env.B.Root, http.MethodPut, path, quota)
		if err == nil && st < 300 {
			t.Errorf("SECURITY: B set a quota on A's bucket through %s (HTTP %d)", path, st)
		}
	}

	if v, ok := subUsers(t, env.A.Root)[victim.AK]; !ok || !v.Enabled {
		t.Fatalf("SECURITY: tenant A's sub-user was disabled or deleted by tenant B")
	}
	mustOK(t, "A's key still works", put(ctx, victim.creds, name, "still.txt", "ok"))
}

// I04: the driver refuses to grant on a bucket its class does not own, as a
// forged COSI Bucket object pointing at another tenant's bucket would ask.
func TestI04_GrantOnForeignBucket(t *testing.T) {
	check(t, "I04", "Isolation", "Driver refuses to grant on a bucket owned by another tenant (forged Bucket object)")
	ctx := ctxT(t)
	foreign := rawBucket(t, env.B.Root, "i04")
	stub.setBucket(foreign, classParams(env.A, nil)) // Bucket object claims tenant A's class
	account := accountName()
	a, err := grant(ctx, newDriver(), foreign, account, config.AccessReadWrite)
	if err == nil {
		dropSubUser(env.A.Root, a.AK)
		t.Fatalf("SECURITY: granted access on tenant B's bucket through tenant A's class")
	}
	note(t, "refused with %s", errCode(err))
	for _, u := range subUsers(t, env.A.Root) {
		if u.Tag == driver.SubUserTag(account) {
			dropSubUser(env.A.Root, u.AccessKey)
			t.Errorf("a sub-user was created although the grant was refused")
		}
	}
	if p := policyOf(t, env.B.Root, foreign); p != "" {
		t.Errorf("SECURITY: tenant B's bucket policy was modified: %s", p)
	}
}

// I05: a tenant cannot squat the tag of another tenant's future grant.
func TestI05_TagSquattingAcrossTenants(t *testing.T) {
	check(t, "I05", "Isolation", "A sub-user tag pre-created by tenant B does not block or hijack tenant A's grant")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "i05", nil)
	account := accountName()
	squat, err := mg(env.B.Root).CreateSubUser(ctx, driver.SubUserTag(account))
	if err != nil {
		t.Fatalf("tenant B cannot create the tag: %v", err)
	}
	register(squat.SecretKey)
	t.Cleanup(func() { dropSubUser(env.B.Root, squat.AccessKey) })

	a, err := grant(ctx, d, name, account, config.AccessReadWrite)
	if err != nil {
		finding(t, "tenant A's grant fails when tenant B already uses tag %q (%s): sub-user tags look global, so a tenant who learns a BucketAccess UID can block that grant", driver.SubUserTag(account), errCode(err))
		return
	}
	t.Cleanup(func() { dropSubUser(env.A.Root, a.AK) })
	if a.AK == squat.AccessKey {
		t.Fatalf("SECURITY: tenant A's workload received tenant B's sub-user keys")
	}
	if _, ok := subUsers(t, env.A.Root)[a.AK]; !ok {
		t.Errorf("granted key is not a sub-user of tenant A")
	}
	mustDeny(t, "tenant B's squatting key on A's bucket", head(ctx, creds{squat.AccessKey, squat.SecretKey}, name))
	note(t, "same tag accepted for two root users; the grant used tenant A's own sub-user")
}

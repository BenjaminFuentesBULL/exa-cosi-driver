//go:build lab

package lab

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/policy"
)

// C01: a read-write grant can do exactly the object operations it needs.
func TestC01_ReadWrite(t *testing.T) {
	check(t, "C01", "Access", "Read-write sub-user: put, get, head, list, delete on its bucket")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "c01", nil)
	rw := mustGrant(t, d, env.A, name, config.AccessReadWrite)

	if rw.AK == env.A.Root.AK || rw.SK == env.A.Root.SK {
		t.Fatalf("SECURITY: the workload received the root user keys")
	}
	u, ok := subUsers(t, env.A.Root)[rw.AK]
	switch {
	case !ok:
		t.Fatalf("granted key %s is not a sub-user of tenant A", rw.AK)
	case u.Tag != "cosi-"+rw.Account:
		t.Errorf("sub-user tag %q, want %q", u.Tag, "cosi-"+rw.Account)
	}

	mustOK(t, "HeadBucket", head(ctx, rw.creds, name))
	mustOK(t, "put", put(ctx, rw.creds, name, "a/b.txt", "hello"))
	if got, err := get(ctx, rw.creds, name, "a/b.txt"); err != nil || got != "hello" {
		t.Errorf("get: %q %v", got, err)
	}
	if keys, err := list(ctx, rw.creds, name); err != nil || len(keys) != 1 {
		t.Errorf("list: %v %v", keys, err)
	}
	mustOK(t, "delete", del(ctx, rw.creds, name, "a/b.txt"))
}

// C02: multipart upload, the path used for large model files.
func TestC02_ReadWriteMultipart(t *testing.T) {
	check(t, "C02", "Access", "Read-write sub-user: multipart upload, list parts, complete and abort")
	realOnly(t, "multipart uploads")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "c02", nil)
	rw := mustGrant(t, d, env.A, name, config.AccessReadWrite)
	cli := s3c(rw.creds)

	up, err := cli.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(name), Key: aws.String("model.bin")})
	if err != nil {
		t.Fatalf("create upload: %v", err)
	}
	var parts []types.CompletedPart
	for i := int32(1); i <= 2; i++ {
		out, err := cli.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(name), Key: aws.String("model.bin"), UploadId: up.UploadId,
			PartNumber: aws.Int32(i), Body: strings.NewReader(strings.Repeat("m", 5<<20)),
		})
		if err != nil {
			t.Fatalf("upload part %d: %v", i, err)
		}
		parts = append(parts, types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(i)})
	}
	// Resuming an upload starts with ListMultipartUploads, then ListParts.
	sub := subUsers(t, env.A.Root)[rw.AK]
	rootUUID := self(t, env.A.Root).UUID
	if lu, err := s3c(env.A.Root).ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(name)}); err != nil {
		note(t, "the bucket owner cannot list uploads in progress: %s", errCode(err))
	} else {
		for _, u := range lu.Uploads {
			if aws.ToString(u.UploadId) != aws.ToString(up.UploadId) || u.Initiator == nil {
				continue
			}
			switch id := aws.ToString(u.Initiator.ID); id {
			case sub.UUID:
				note(t, "an upload started by a sub-user lists the sub-user as Initiator")
			case rootUUID:
				finding(t, "an upload started by a sub-user lists the root user as Initiator, not the sub-user: S3DS does not seem to track the sub-user as initiator, which may explain why ListParts is refused to it (\"Abort and list-parts are exempt\" relies on the initiator)")
			default:
				note(t, "upload Initiator is %q (sub-user %s, root %s)", id, sub.UUID, rootUUID)
			}
		}
	}
	if _, err := cli.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: aws.String(name)}); err != nil {
		finding(t, "a read-write sub-user cannot list the uploads in progress of its bucket (%s): ListMultipartUploads ignores the bucket policy, and no grantable action covers it, so clients (boto3, rclone, SDKs) cannot find an upload to resume", errCode(err))
	} else {
		note(t, "a read-write sub-user can list the uploads in progress")
	}
	lp, err := cli.ListParts(ctx, &s3.ListPartsInput{Bucket: aws.String(name), Key: aws.String("model.bin"), UploadId: up.UploadId})
	switch {
	case errCode(err) == "AccessDenied":
		// The S3DS API reference says s3:ListMultipartUploadParts (granted)
		// controls ListParts. Clients only need it to resume an upload.
		finding(t, "ListParts is refused to a read-write sub-user although its statement grants s3:ListMultipartUploadParts (S3DS documents that action as controlling ListParts): resuming an interrupted multipart upload fails; uploads themselves work")
	case err != nil || len(lp.Parts) != 2:
		t.Errorf("list parts: %v %v", lp, err)
	}
	_, err = cli.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(name), Key: aws.String("model.bin"), UploadId: up.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	})
	mustOK(t, "complete upload", err)

	up2, err := cli.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(name), Key: aws.String("aborted.bin")})
	if err != nil {
		t.Fatalf("create second upload: %v", err)
	}
	_, err = cli.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: aws.String(name), Key: aws.String("aborted.bin"), UploadId: up2.UploadId})
	mustOK(t, "abort upload", err)
}

// C13: the bucket-policy dialect the driver relies on.
func TestC13_PolicyDialect(t *testing.T) {
	check(t, "C13", "Access", "Bucket-policy dialect: resource and actions accepted by S3DS")
	realOnly(t, "S3DS policy validation")
	ctx := ctxT(t)
	name, _ := mustBucket(t, newDriver(), env.A, "c13", nil)
	u := rawSubUser(t, env.A.Root, "lab-dialect-"+randHex(3))
	try := func(label, resource, action string) error {
		doc := fmt.Sprintf(`{"Version":"%s","Statement":[{"Sid":"lab","Effect":"Allow","Principal":{"DDN":["%s"]},"Action":["%s"],"Resource":"%s"}]}`,
			policy.Version, u.UUID, action, resource)
		_, err := s3c(env.A.Root).PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(name), Policy: aws.String(doc)})
		if err != nil {
			note(t, "%s refused: %s", label, errCode(err))
		} else {
			note(t, "%s accepted", label)
		}
		return err
	}
	if err := try("bucket name as Resource (driver format)", name, "s3:GetObject"); err != nil {
		t.Errorf("S3DS refuses the Resource format the driver writes: %v", err)
	}
	try("Resource arn:aws:s3:::bucket/*", "arn:aws:s3:::"+name+"/*", "s3:GetObject")
	for _, a := range append(append([]string{}, policy.ActionsReadWrite...), "s3:ListBucketMultipartUploads") {
		err := try("action "+a, name, a)
		if err != nil && slices.Contains(policy.ActionsReadWrite, a) {
			t.Errorf("S3DS refuses action %s that the driver grants: %v", a, err)
		}
	}
}

// C03: a read-only grant reads but never changes anything.
func TestC03_ReadOnly(t *testing.T) {
	check(t, "C03", "Access", "Read-only sub-user: get, head, list work; put, delete, multi-delete are refused")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "c03", nil)
	ro := mustGrant(t, d, env.A, name, config.AccessReadOnly)
	mustOK(t, "seed object as root", put(ctx, env.A.Root, name, "data.txt", "ro"))

	mustOK(t, "HeadBucket with read-only grant (R6: SDK startup checks)", head(ctx, ro.creds, name))
	if got, err := get(ctx, ro.creds, name, "data.txt"); err != nil || got != "ro" {
		t.Errorf("get: %q %v", got, err)
	}
	if _, err := list(ctx, ro.creds, name); err != nil {
		t.Errorf("list: %v", err)
	}
	mustDeny(t, "read-only put", put(ctx, ro.creds, name, "new.txt", "x"))
	mustDeny(t, "read-only overwrite", put(ctx, ro.creds, name, "data.txt", "overwritten"))
	mustDeny(t, "read-only delete", del(ctx, ro.creds, name, "data.txt"))
	_, err := s3c(ro.creds).DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(name),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: aws.String("data.txt")}}},
	})
	if err == nil {
		note(t, "DeleteObjects call returned success for a read-only key (per-key errors may be inside the response)")
	}
	if got, err := get(ctx, env.A.Root, name, "data.txt"); err != nil || got != "ro" {
		t.Errorf("SECURITY: read-only key changed data: %q %v", got, err)
	}
}

// C04: read-only keys cannot start or cancel uploads.
func TestC04_ReadOnlyMultipart(t *testing.T) {
	check(t, "C04", "Access", "Read-only sub-user cannot start, list or abort multipart uploads")
	realOnly(t, "multipart uploads")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "c04", nil)
	ro := mustGrant(t, d, env.A, name, config.AccessReadOnly)
	cli := s3c(ro.creds)

	_, err := cli.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(name), Key: aws.String("x")})
	mustDeny(t, "read-only CreateMultipartUpload", err)

	up, err := s3c(env.A.Root).CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(name), Key: aws.String("root.bin")})
	if err != nil {
		t.Fatalf("root upload: %v", err)
	}
	_, err = cli.ListParts(ctx, &s3.ListPartsInput{Bucket: aws.String(name), Key: aws.String("root.bin"), UploadId: up.UploadId})
	mustDeny(t, "read-only ListParts", err)
	_, err = cli.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: aws.String(name), Key: aws.String("root.bin"), UploadId: up.UploadId})
	mustDeny(t, "read-only AbortMultipartUpload of the owner's upload", err)
}

// C05: sub-users never administer buckets, even the one they are granted.
func TestC05_NoBucketAdministration(t *testing.T) {
	check(t, "C05", "Access", "Sub-user cannot create/delete buckets nor change policy, ACL, versioning or ownership")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "c05", nil)
	rw := mustGrant(t, d, env.A, name, config.AccessReadWrite)
	cli := s3c(rw.creds)
	before := policyOf(t, env.A.Root, name)

	newName := bucketName("c05-sub")
	_, err := cli.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(newName)})
	mustDeny(t, "sub-user CreateBucket", err)
	if err == nil {
		purgeBucket(t, rw.creds, newName)
	}

	_, err = cli.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: aws.String(name)})
	mustDeny(t, "sub-user GetBucketPolicy", err)
	selfAdmin := fmt.Sprintf(`{"Version":"%s","Statement":[{"Sid":"escalate","Effect":"Allow","Principal":{"DDN":["%s"]},"Action":["s3:*"],"Resource":"%s"}]}`,
		policy.Version, subUsers(t, env.A.Root)[rw.AK].UUID, name)
	_, err = cli.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String(name), Policy: aws.String(selfAdmin)})
	mustDeny(t, "sub-user PutBucketPolicy granting itself s3:*", err)
	_, err = cli.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: aws.String(name)})
	mustDeny(t, "sub-user DeleteBucketPolicy", err)
	_, err = cli.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: aws.String(name),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusSuspended}})
	mustDeny(t, "sub-user PutBucketVersioning", err)
	_, err = cli.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{Bucket: aws.String(name),
		OwnershipControls: &types.OwnershipControls{Rules: []types.OwnershipControlsRule{{ObjectOwnership: types.ObjectOwnershipObjectWriter}}}})
	mustDeny(t, "sub-user PutBucketOwnershipControls", err)
	_, err = cli.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: aws.String(name)})
	mustDeny(t, "sub-user GetBucketAcl", err)
	_, err = cli.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(name)})
	mustDeny(t, "sub-user DeleteBucket (empty bucket)", err)

	if !bucketExists(ctx, env.A.Root, name) {
		t.Fatalf("SECURITY: bucket deleted by a sub-user")
	}
	if after := policyOf(t, env.A.Root, name); after != before {
		t.Errorf("SECURITY: policy changed by a sub-user:\nbefore %s\nafter  %s", before, after)
	}
	if got := ownershipOf(t, env.A.Root, name); got != config.OwnershipBucketOwnerEnforced {
		t.Errorf("SECURITY: ownership controls changed by a sub-user: %q", got)
	}
}

// C06: nothing a sub-user does can make data public.
func TestC06_NoPublicExposure(t *testing.T) {
	check(t, "C06", "Access", "No anonymous access; a sub-user cannot make objects or the bucket public")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "c06", nil)
	rw := mustGrant(t, d, env.A, name, config.AccessReadWrite)
	mustOK(t, "put", put(ctx, rw.creds, name, "secret.txt", "s"))
	cli := s3c(rw.creds)

	_, err := cli.PutObjectAcl(ctx, &s3.PutObjectAclInput{Bucket: aws.String(name), Key: aws.String("secret.txt"), ACL: types.ObjectCannedACLPublicRead})
	mustDeny(t, "sub-user PutObjectAcl public-read", err)
	_, err = cli.PutBucketAcl(ctx, &s3.PutBucketAclInput{Bucket: aws.String(name), ACL: types.BucketCannedACLPublicReadWrite})
	mustDeny(t, "sub-user PutBucketAcl public-read-write", err)
	_, err = cli.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(name), Key: aws.String("public.txt"),
		Body: strings.NewReader("p"), ACL: types.ObjectCannedACLPublicRead})
	if err == nil {
		note(t, "PutObject with x-amz-acl: public-read accepted (BucketOwnerEnforced should ignore the ACL)")
	}

	for _, p := range []struct{ method, path string }{
		{http.MethodGet, "/" + name + "/secret.txt"},
		{http.MethodGet, "/" + name + "/public.txt"},
		{http.MethodGet, "/" + name + "?list-type=2"},
		{http.MethodHead, "/" + name},
		{http.MethodPut, "/" + name + "/anon.txt"},
		{http.MethodDelete, "/" + name + "/secret.txt"},
		{http.MethodGet, "/"},
	} {
		st, err := anon(ctx, p.method, p.path, []byte("anon"))
		if err != nil {
			t.Errorf("anonymous %s %s: %v", p.method, p.path, err)
			continue
		}
		if st < 300 {
			t.Errorf("SECURITY: anonymous %s %s answered %d", p.method, p.path, st)
		}
	}
	if got, err := get(ctx, env.A.Root, name, "secret.txt"); err != nil || got != "s" {
		t.Errorf("object changed by anonymous calls: %q %v", got, err)
	}
}

// C07: a grant on one bucket gives nothing on the tenant's other buckets.
func TestC07_ScopedToItsBucket(t *testing.T) {
	check(t, "C07", "Access", "A sub-user has no access to the tenant's other buckets")
	ctx := ctxT(t)
	d := newDriver()
	mine, _ := mustBucket(t, d, env.A, "c07-mine", nil)
	other, _ := mustBucket(t, d, env.A, "c07-other", nil)
	_ = mustGrant(t, d, env.A, other, config.AccessReadWrite) // other has its own policy
	rw := mustGrant(t, d, env.A, mine, config.AccessReadWrite)
	mustOK(t, "seed other bucket", put(ctx, env.A.Root, other, "o.txt", "other"))

	mustDeny(t, "HeadBucket on another bucket", head(ctx, rw.creds, other))
	_, err := list(ctx, rw.creds, other)
	mustDeny(t, "list another bucket", err)
	_, err = get(ctx, rw.creds, other, "o.txt")
	mustDeny(t, "get from another bucket", err)
	mustDeny(t, "put into another bucket", put(ctx, rw.creds, other, "x.txt", "x"))
	mustDeny(t, "delete in another bucket", del(ctx, rw.creds, other, "o.txt"))
}

// C08: CopyObject cannot move data across a permission boundary.
func TestC08_CopyAcrossBuckets(t *testing.T) {
	check(t, "C08", "Access", "CopyObject cannot read from or write to a bucket the key is not granted")
	realOnly(t, "CopyObject")
	ctx := ctxT(t)
	d := newDriver()
	mine, _ := mustBucket(t, d, env.A, "c08-mine", nil)
	other, _ := mustBucket(t, d, env.A, "c08-other", nil)
	foreign := rawBucket(t, env.B.Root, "c08-tenantb")
	rw := mustGrant(t, d, env.A, mine, config.AccessReadWrite)
	mustOK(t, "seed other", put(ctx, env.A.Root, other, "o.txt", "other"))
	mustOK(t, "seed tenant B", put(ctx, env.B.Root, foreign, "b.txt", "tenant-b"))
	mustOK(t, "seed mine", put(ctx, rw.creds, mine, "m.txt", "mine"))
	cli := s3c(rw.creds)

	cp := func(srcBucket, srcKey, dstBucket, dstKey string) error {
		_, err := cli.CopyObject(ctx, &s3.CopyObjectInput{Bucket: aws.String(dstBucket), Key: aws.String(dstKey), CopySource: aws.String(srcBucket + "/" + srcKey)})
		return err
	}
	mustOK(t, "copy within its bucket", cp(mine, "m.txt", mine, "m2.txt"))
	mustDeny(t, "copy from another bucket of the tenant into its bucket", cp(other, "o.txt", mine, "stolen.txt"))
	mustDeny(t, "copy from tenant B's bucket into its bucket", cp(foreign, "b.txt", mine, "stolen-b.txt"))
	mustDeny(t, "copy from its bucket into another bucket", cp(mine, "m.txt", other, "pushed.txt"))
	if _, err := get(ctx, env.A.Root, mine, "stolen-b.txt"); err == nil {
		t.Errorf("SECURITY: tenant B data was copied into tenant A's bucket")
	}
}

// C09: bucket listing does not leak other buckets.
func TestC09_ListBuckets(t *testing.T) {
	check(t, "C09", "Access", "ListBuckets does not reveal buckets outside the caller's scope")
	realOnly(t, "service-level ListBuckets")
	ctx := ctxT(t)
	d := newDriver()
	mine, _ := mustBucket(t, d, env.A, "c09-mine", nil)
	other, _ := mustBucket(t, d, env.A, "c09-other", nil)
	foreign := rawBucket(t, env.B.Root, "c09-tenantb")
	rw := mustGrant(t, d, env.A, mine, config.AccessReadWrite)

	names := func(c creds) ([]string, error) {
		out, err := s3c(c).ListBuckets(ctx, &s3.ListBucketsInput{})
		if err != nil {
			return nil, err
		}
		var n []string
		for _, b := range out.Buckets {
			n = append(n, aws.ToString(b.Name))
		}
		return n, nil
	}
	got, err := names(rw.creds)
	if err != nil {
		note(t, "sub-user ListBuckets refused: %s (no user policy granting s3:ListAllMyBuckets)", errCode(err))
	} else {
		note(t, "sub-user ListBuckets returned %d buckets", len(got))
		for _, n := range got {
			switch n {
			case foreign:
				t.Errorf("SECURITY: sub-user of tenant A lists tenant B bucket %s", n)
			case other:
				finding(t, "a sub-user sees the names of the tenant's other buckets (%s)", n)
			}
		}
	}
	bNames, err := names(env.B.Root)
	if err != nil {
		t.Fatalf("tenant B ListBuckets: %v", err)
	}
	for _, n := range bNames {
		if n == mine || n == other {
			t.Errorf("SECURITY: tenant B lists tenant A bucket %s", n)
		}
	}
}

// C10: sub-user keys cannot drive the management API.
func TestC10_SubUserCannotUseMgmt(t *testing.T) {
	check(t, "C10", "Access", "Sub-user keys cannot list, create, disable or delete users on the management API")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "c10", nil)
	rw := mustGrant(t, d, env.A, name, config.AccessReadWrite)
	victim := mustGrant(t, d, env.A, name, config.AccessReadOnly)
	m := mg(rw.creds)

	_, err := m.List(ctx)
	mustDeny(t, "sub-user lists users", err)
	u, err := m.CreateSubUser(ctx, "lab-escalate-"+randHex(3))
	mustDeny(t, "sub-user creates a user", err)
	if err == nil {
		register(u.SecretKey)
		dropSubUser(env.A.Root, u.AccessKey)
	}
	mustDeny(t, "sub-user disables another sub-user", m.SetEnabled(ctx, victim.AK, false))
	mustDeny(t, "sub-user deletes another sub-user", m.Delete(ctx, victim.AK))
	mustDeny(t, "sub-user sets a quota", m.SetBucketQuota(ctx, name, "1K", 1))
	st, _, err := mgmtRaw(ctx, &rw.creds, http.MethodPost, "/mgmt/accesskeys/"+victim.AK+"/regenerate?type=accesskey", nil)
	if err == nil && st < 300 {
		t.Errorf("SECURITY: sub-user regenerated another sub-user's keys (HTTP %d)", st)
	}
	st, _, err = mgmtRaw(ctx, nil, http.MethodGet, "/mgmt/accesskeys", nil)
	if err == nil && st < 300 {
		t.Errorf("SECURITY: unauthenticated management listing answered %d", st)
	}

	if v, ok := subUsers(t, env.A.Root)[victim.AK]; !ok || !v.Enabled {
		t.Fatalf("SECURITY: the other sub-user was disabled or deleted by a sub-user")
	}
	mustOK(t, "victim still works", head(ctx, victim.creds, name))
}

// C11 (R1): every granted key can read what any other granted key wrote.
func TestC11_CrossAccessSameBucket(t *testing.T) {
	check(t, "C11", "Access", "Two read-write keys and a read-only key share objects (BucketOwnerEnforced)")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "c11", nil)
	w1 := mustGrant(t, d, env.A, name, config.AccessReadWrite)
	w2 := mustGrant(t, d, env.A, name, config.AccessReadWrite)
	ro := mustGrant(t, d, env.A, name, config.AccessReadOnly)

	mustOK(t, "writer 1 put", put(ctx, w1.creds, name, "shared.txt", "from-w1"))
	if got, err := get(ctx, w2.creds, name, "shared.txt"); err != nil || got != "from-w1" {
		t.Errorf("writer 2 cannot read writer 1's object: %q %v", got, err)
	}
	if got, err := get(ctx, ro.creds, name, "shared.txt"); err != nil || got != "from-w1" {
		t.Errorf("reader cannot read writer 1's object: %q %v", got, err)
	}
	mustOK(t, "writer 2 overwrites writer 1's object", put(ctx, w2.creds, name, "shared.txt", "from-w2"))
	if got, err := get(ctx, w1.creds, name, "shared.txt"); err != nil || got != "from-w2" {
		t.Errorf("writer 1 cannot read writer 2's overwrite: %q %v", got, err)
	}
	if got, err := get(ctx, env.A.Root, name, "shared.txt"); err != nil || got != "from-w2" {
		t.Errorf("root cannot read objects written by sub-users: %q %v", got, err)
	}
	mustOK(t, "writer 1 deletes writer 2's object", del(ctx, w1.creds, name, "shared.txt"))

	if env.Target != "real" {
		return
	}
	t.Run("ObjectWriter", func(t *testing.T) {
		ow, _ := mustBucket(t, d, env.A, "c11-ow", map[string]string{config.KeyObjectOwnership: config.OwnershipObjectWriter})
		a := mustGrant(t, d, env.A, ow, config.AccessReadWrite)
		b := mustGrant(t, d, env.A, ow, config.AccessReadWrite)
		mustOK(t, "a put", put(ctx, a.creds, ow, "x.txt", "a"))
		if _, err := get(ctx, b.creds, ow, "x.txt"); err != nil {
			finding(t, "with objectOwnership=ObjectWriter, a second key cannot read the first key's objects (%s): keep BucketOwnerEnforced for shared buckets", errCode(err))
		} else {
			note(t, "with ObjectWriter, keys still read each other's objects")
		}
		if _, err := get(ctx, env.A.Root, ow, "x.txt"); err != nil {
			finding(t, "with objectOwnership=ObjectWriter, the root user cannot read a sub-user's object (%s)", errCode(err))
		}
	})
}

// C12: presigned URLs follow the key's lifetime.
func TestC12_PresignedURLs(t *testing.T) {
	check(t, "C12", "Access", "Presigned URLs work, expire, and die with the revoked key")
	realOnly(t, "query-string authentication")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "c12", nil)
	rw, err := grant(ctx, d, name, accountName(), config.AccessReadWrite)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dropSubUser(env.A.Root, rw.AK) })
	mustOK(t, "put", put(ctx, rw.creds, name, "p.txt", "presigned"))
	pc := s3.NewPresignClient(s3c(rw.creds))
	sign := func(exp time.Duration) string {
		req, err := pc.PresignGetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(name), Key: aws.String("p.txt")},
			func(o *s3.PresignOptions) { o.Expires = exp })
		if err != nil {
			t.Fatalf("presign: %v", err)
		}
		return req.URL
	}
	fetch := func(u string) (int, string) {
		resp, err := env.HTTP.Get(u)
		if err != nil {
			t.Fatalf("GET presigned: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	long := sign(15 * time.Minute)
	if st, body := fetch(long); st != http.StatusOK || body != "presigned" {
		t.Fatalf("presigned GET: %d %q", st, body)
	}
	short := sign(2 * time.Second)
	time.Sleep(5 * time.Second)
	if st, _ := fetch(short); st < 300 {
		t.Errorf("SECURITY: expired presigned URL still answers %d", st)
	}

	mustOK(t, "revoke", revoke(ctx, d, name, rw.AK))
	took := eventuallyDenied(t, "a presigned URL signed by a revoked key", func() error {
		if st, _ := fetch(long); st >= 300 {
			return fmt.Errorf("HTTP %d", st)
		}
		return nil
	})
	note(t, "presigned URL of a revoked key stopped working after %s", took.Round(time.Second))
}

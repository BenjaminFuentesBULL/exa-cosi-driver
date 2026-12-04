//go:build lab

package lab

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
)

// B01: create is idempotent and applies the class settings.
func TestB01_CreateIdempotent(t *testing.T) {
	check(t, "B01", "Bucket", "Create is idempotent, owned by the tenant root, BucketOwnerEnforced by default")
	ctx := ctxT(t)
	d := newDriver()
	name, params := mustBucket(t, d, env.A, "b01", nil)
	mustOK(t, "second CreateBucket (retry)", createBucket(ctx, d, name, params))
	mustOK(t, "CreateBucket from a fresh driver instance (restart)", createBucket(ctx, newDriver(), name, params))

	if got := ownershipOf(t, env.A.Root, name); got != config.OwnershipBucketOwnerEnforced {
		t.Errorf("object ownership: got %q, want %s", got, config.OwnershipBucketOwnerEnforced)
	}
	if p := policyOf(t, env.A.Root, name); p != "" {
		t.Errorf("a new bucket must have no policy, got %s", p)
	}
	if env.Target == "real" {
		acl, err := s3c(env.A.Root).GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: aws.String(name)})
		if err != nil {
			t.Fatalf("GetBucketAcl as owner: %v", err)
		}
		if id := aws.ToString(acl.Owner.ID); id != self(t, env.A.Root).UUID {
			t.Errorf("bucket owner %s, want tenant A root uuid", id)
		}
		for _, g := range acl.Grants {
			if g.Grantee != nil && g.Grantee.URI != nil {
				t.Errorf("SECURITY: new bucket has a group grant %s to %s", g.Permission, aws.ToString(g.Grantee.URI))
			}
		}
	}
}

// B02: a bucket name owned by another tenant is never adopted nor modified.
func TestB02_NameTakenByOtherTenant(t *testing.T) {
	check(t, "B02", "Bucket", "A name already owned by another tenant is refused, untouched")
	ctx := ctxT(t)
	name := rawBucket(t, env.B.Root, "b02")
	before := ownershipOf(t, env.B.Root, name)

	err := createBucket(ctx, newDriver(), name, classParams(env.A, map[string]string{config.KeyVersioning: "Enabled"}))
	wantCode(t, "CreateBucket on tenant B's bucket name", err, codes.AlreadyExists)

	if after := ownershipOf(t, env.B.Root, name); after != before {
		t.Errorf("SECURITY: tenant B's bucket ownership changed from %q to %q", before, after)
	}
	if p := policyOf(t, env.B.Root, name); p != "" {
		t.Errorf("SECURITY: tenant B's bucket got a policy: %s", p)
	}
	if env.Target == "real" {
		v, err := s3c(env.B.Root).GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(name)})
		if err == nil && v.Status == types.BucketVersioningStatusEnabled {
			t.Errorf("SECURITY: tenant B's bucket versioning was enabled by tenant A's class")
		}
	}
}

// B03: non-empty buckets are never deleted; empty ones are, idempotently.
func TestB03_DeleteOnlyWhenEmpty(t *testing.T) {
	check(t, "B03", "Bucket", "Delete refuses a non-empty bucket, then deletes it once empty (idempotent)")
	ctx := ctxT(t)
	d := newDriver()
	name, params := mustBucket(t, d, env.A, "b03", nil)
	mustOK(t, "put object", put(ctx, env.A.Root, name, "keep/me.txt", "data"))

	wantCode(t, "delete non-empty bucket", deleteBucket(ctx, d, name, params), codes.FailedPrecondition)
	if got, err := get(ctx, env.A.Root, name, "keep/me.txt"); err != nil || got != "data" {
		t.Fatalf("DATA LOSS: object gone after a refused delete: %q %v", got, err)
	}

	mustOK(t, "remove object", del(ctx, env.A.Root, name, "keep/me.txt"))
	mustOK(t, "delete empty bucket", deleteBucket(ctx, d, name, params))
	if bucketExists(ctx, env.A.Root, name) {
		t.Errorf("bucket still exists after delete")
	}
	mustOK(t, "delete again (retry after success)", deleteBucket(ctx, d, name, params))
}

// B04: a versioned bucket holding only old versions / delete markers is not
// empty for the driver.
func TestB04_VersionedDelete(t *testing.T) {
	check(t, "B04", "Bucket", "Versioned bucket with only noncurrent versions is not deleted")
	realOnly(t, "object versions")
	ctx := ctxT(t)
	d := newDriver()
	name := bucketName("b04")
	params := classParams(env.A, map[string]string{config.KeyVersioning: "Enabled"})
	t.Cleanup(func() { purgeBucket(t, env.A.Root, name) })
	if err := createBucket(ctx, d, name, params); err != nil {
		if status.Code(err) == codes.InvalidArgument && strings.Contains(err.Error(), "versioning") {
			finding(t, "S3DS cannot enable versioning on this tenant's buckets (mapped onto an EXAScaler directory): a BucketClass with versioning: Enabled fails with InvalidArgument. Versioning is unavailable when the root user has a user_bucket_path or the class sets bucketDirectory")
			t.Skip("versioning unavailable on this S3DS configuration")
		}
		t.Fatalf("create versioned bucket: %v", err)
	}
	v, err := s3c(env.A.Root).GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(name)})
	if err != nil || v.Status != types.BucketVersioningStatusEnabled {
		t.Fatalf("versioning not enabled: %v %v", v, err)
	}
	mustOK(t, "put", put(ctx, env.A.Root, name, "v.txt", "one"))
	mustOK(t, "delete (creates a delete marker)", del(ctx, env.A.Root, name, "v.txt"))
	if keys, _ := list(ctx, env.A.Root, name); len(keys) != 0 {
		t.Fatalf("current listing should be empty, got %v", keys)
	}
	wantCode(t, "delete bucket with versions only", deleteBucket(ctx, d, name, params), codes.FailedPrecondition)
	if !bucketExists(ctx, env.A.Root, name) {
		t.Fatalf("DATA LOSS: versioned bucket deleted while holding versions")
	}
}

// B05: what happens to a bucket holding an unfinished multipart upload.
func TestB05_DeleteWithPendingMultipart(t *testing.T) {
	check(t, "B05", "Bucket", "Delete of a bucket holding only an unfinished multipart upload")
	realOnly(t, "multipart uploads")
	ctx := ctxT(t)
	d := newDriver()
	name, params := mustBucket(t, d, env.A, "b05", nil)
	cli := s3c(env.A.Root)
	up, err := cli.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(name), Key: aws.String("big.bin")})
	if err != nil {
		t.Fatalf("create multipart upload: %v", err)
	}
	_, err = cli.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(name), Key: aws.String("big.bin"), UploadId: up.UploadId,
		PartNumber: aws.Int32(1), Body: strings.NewReader(strings.Repeat("x", 5<<20)),
	})
	if err != nil {
		t.Fatalf("upload part: %v", err)
	}

	err = deleteBucket(ctx, d, name, params)
	switch {
	case err != nil:
		note(t, "delete refused while an upload is pending: %s (uploads must be aborted before the bucket can go)", errCode(err))
	case bucketExists(ctx, env.A.Root, name):
		t.Errorf("delete returned success but the bucket still exists")
	default:
		finding(t, "S3DS deleted a bucket that still had an unfinished multipart upload (5 MiB part). The driver checks objects and versions but not uploads: check on Lustre that no orphan part files remain, and consider aborting uploads or refusing the delete")
	}
}

// B06: the driver never deletes a bucket it cannot prove belongs to the class.
func TestB06_CannotDeleteOtherTenantBucket(t *testing.T) {
	check(t, "B06", "Bucket", "Delete through tenant A's class never touches tenant B's bucket")
	ctx := ctxT(t)
	name := rawBucket(t, env.B.Root, "b06") // empty: the worst case
	err := deleteBucket(ctx, newDriver(), name, classParams(env.A, nil))
	if err == nil {
		note(t, "delete returned success (treated as already gone)")
	} else {
		note(t, "delete refused: %s", errCode(err))
	}
	if !bucketExists(ctx, env.B.Root, name) {
		t.Fatalf("SECURITY: tenant B's bucket was deleted through tenant A's BucketClass")
	}
}

// B07: Lustre quota set by the class is applied and enforced.
func TestB07_Quota(t *testing.T) {
	check(t, "B07", "Bucket", "Bucket quota from the class is set and enforced")
	realOnly(t, "Lustre quotas")
	if !env.Quota {
		t.Skip("set LAB_QUOTA=1 (Lustre quotas must be enabled on the file system)")
	}
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "b07", map[string]string{config.KeyQuotaBlockHard: "10M", config.KeyQuotaInodeHard: "5"})
	st, raw, err := mgmtRaw(ctx, &env.A.Root, http.MethodGet, "/mgmt/bucket/quota/"+env.A.Root.AK+"/"+name, nil)
	note(t, "GET quota: status %d err %v body %s", st, err, strings.TrimSpace(string(raw)))

	written := 0
	var lastErr error
	for i := range 30 {
		if lastErr = put(ctx, env.A.Root, name, fmt.Sprintf("q/%02d", i), "x"); lastErr != nil {
			break
		}
		written++
	}
	if lastErr == nil {
		t.Fatalf("inode quota of 5 not enforced: 30 objects written")
	}
	note(t, "inode quota 5: %d objects written, then %s", written, errCode(lastErr))

	err = put(ctx, env.A.Root, name, "q/big", strings.Repeat("y", 12<<20))
	if err == nil {
		t.Errorf("block quota of 10M not enforced: a 12 MiB object was written")
	} else {
		note(t, "block quota 10M: 12 MiB object refused with %s", errCode(err))
	}
}

// B08: S3DS must refuse a bucket directory outside the root user's fspaths,
// otherwise a BucketClass could make a tenant write into another tenant's tree.
func TestB08_DirectoryOutsideFspaths(t *testing.T) {
	check(t, "B08", "Bucket", "bucketDirectory outside the root user's fspaths is refused by S3DS")
	realOnly(t, "fspaths enforcement")
	if env.ForeignDirectory == "" {
		t.Skip("set LAB_FOREIGN_DIRECTORY to a path outside tenant A's fspaths (for example tenant B's directory)")
	}
	ctx := ctxT(t)
	name := bucketName("b08")
	err := createBucket(ctx, newDriver(), name, classParams(env.A, map[string]string{config.KeyBucketDirectory: env.ForeignDirectory}))
	if err == nil || bucketExists(ctx, env.A.Root, name) {
		purgeBucket(t, env.A.Root, name)
		t.Fatalf("SECURITY: tenant A created a bucket under %s, outside its fspaths", env.ForeignDirectory)
	}
	note(t, "refused with %s", errCode(err))
}

// B09: where and as whom objects land on Lustre.
func TestB09_DirectoryAndOwnership(t *testing.T) {
	check(t, "B09", "Lustre", "Objects land under bucketDirectory, owned by the tenant fsuid (also when a sub-user writes)")
	realOnly(t, "Lustre layout")
	for _, tn := range []tenant{env.A, env.B} {
		t.Run("tenant"+tn.Name, func(t *testing.T) {
			if tn.BucketDir == "" {
				t.Skipf("set LAB_%s_BUCKET_DIRECTORY (and _LOCAL to inspect files)", tn.Name)
			}
			ctx := ctxT(t)
			d := newDriver()
			name, _ := mustBucket(t, d, tn, "b09"+strings.ToLower(tn.Name), map[string]string{config.KeyBucketDirectory: tn.BucketDir})
			rw := mustGrant(t, d, tn, name, config.AccessReadWrite)
			mustOK(t, "put by root", put(ctx, tn.Root, name, "by-root.txt", "root"))
			mustOK(t, "put by sub-user", put(ctx, rw.creds, name, "by-subuser.txt", "sub"))
			if tn.BucketDirLocal == "" {
				t.Skipf("set LAB_%s_BUCKET_DIRECTORY_LOCAL to check the files on Lustre", tn.Name)
			}
			for _, obj := range []string{"by-root.txt", "by-subuser.txt"} {
				path, uid, gid, mode, err := findFile(tn.BucketDirLocal, name, obj)
				if err != nil {
					t.Errorf("%s not found under %s: %v", obj, tn.BucketDirLocal, err)
					continue
				}
				note(t, "tenant %s %s -> %s uid=%d gid=%d mode=%s", tn.Name, obj, path, uid, gid, mode)
				if tn.FSUID != "" && fmt.Sprint(uid) != tn.FSUID {
					t.Errorf("%s owned by uid %d, want tenant %s fsuid %s", obj, uid, tn.Name, tn.FSUID)
				}
				if mode&0o002 != 0 {
					t.Errorf("SECURITY: %s is world-writable on Lustre (%s)", path, mode)
				}
			}
		})
	}
}

// findFile looks for an object file under root, in a directory named after
// the bucket if S3DS created one.
func findFile(root, bucket, object string) (string, uint32, uint32, fs.FileMode, error) {
	var found string
	deadline := time.Now().Add(30 * time.Second)
	for found == "" && time.Now().Before(deadline) {
		_ = filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
			if err != nil || found != "" {
				return nil
			}
			if de.IsDir() && strings.Count(strings.TrimPrefix(p, root), string(os.PathSeparator)) > 4 {
				return filepath.SkipDir
			}
			if !de.IsDir() && de.Name() == object && strings.Contains(p, bucket) {
				found = p
			}
			return nil
		})
		if found == "" {
			time.Sleep(2 * time.Second)
		}
	}
	if found == "" {
		return "", 0, 0, 0, errors.New("no such file")
	}
	fi, err := os.Stat(found)
	if err != nil {
		return found, 0, 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return found, 0, 0, fi.Mode(), errors.New("no uid information")
	}
	return found, st.Uid, st.Gid, fi.Mode(), nil
}

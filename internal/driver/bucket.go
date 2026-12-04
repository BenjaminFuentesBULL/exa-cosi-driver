package driver

import (
	"context"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/policy"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/mgmt"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/s3api"
)

// DriverCreateBucket implements cosi.ProvisionerServer.
//
// The bucket is named after the COSI Bucket object ("bucket-<claim uid>") and
// owned by the BucketClass root user. Retries are idempotent: S3DS answers
// BucketAlreadyOwnedByYou, or BucketAlreadyExists, in which case ownership is
// proven by reading the bucket ACL owner. A bucket owned by anyone else is
// never adopted.
func (d *Driver) DriverCreateBucket(ctx context.Context, req *cosi.DriverCreateBucketRequest) (*cosi.DriverCreateBucketResponse, error) {
	name := strings.TrimSpace(req.GetName())
	log := d.log.With("op", "CreateBucket", "bucket", name)
	if name == "" {
		return nil, invalidArgument("bucket name is required")
	}
	bc, err := config.ParseBucketClass(req.GetParameters())
	if err != nil {
		return nil, toStatus("CreateBucket", err)
	}
	if err := d.createBucket(ctx, bc, name); err != nil {
		log.Error("create bucket failed", "error", err)
		return nil, toStatus("CreateBucket "+name, err)
	}
	log.Info("bucket ready")
	return &cosi.DriverCreateBucketResponse{
		BucketId: name,
		BucketInfo: &cosi.Protocol{Type: &cosi.Protocol_S3{S3: &cosi.S3{
			Region:           bc.Region,
			SignatureVersion: cosi.S3SignatureVersion_S3V4,
		}}},
	}, nil
}

func (d *Driver) createBucket(ctx context.Context, bc *config.BucketClass, name string) error {
	be, err := d.connect(ctx, &bc.Connection)
	if err != nil {
		return err
	}
	ctx, unlock, err := d.lockBucket(ctx, &bc.Connection, name)
	if err != nil {
		return err
	}
	defer unlock()

	root, err := be.rootUser(ctx)
	if err != nil {
		return err
	}

	err = be.s3.CreateBucket(ctx, name, bc.BucketDirectory)
	switch {
	case err == nil:
	case s3api.HasCode(err, "BucketAlreadyOwnedByYou"):
	case s3api.HasCode(err, "BucketAlreadyExists"):
		owner, ownerErr := be.s3.BucketOwner(ctx, name)
		if ownerErr != nil || owner != root.UUID {
			return status.Errorf(codes.AlreadyExists, "bucket %q already exists and is not owned by root user %s", name, root.AccessKey)
		}
	default:
		return err
	}

	if bc.ObjectOwnership != config.OwnershipNone {
		if err := be.s3.PutOwnershipControls(ctx, name, bc.ObjectOwnership); err != nil {
			return err
		}
	}
	if bc.Versioning {
		if err := be.s3.EnableVersioning(ctx, name); err != nil {
			if s3api.HasCode(err, "InvalidArgument") {
				// Observed on S3DS 6.x: "This bucket is associated with a FS
				// directory and can not be enabled for versioning".
				return invalidArgument("bucket %q: S3DS refused to enable versioning (%v): buckets mapped onto an EXAScaler directory "+
					"(the root user's user_bucket_path, or bucketDirectory) cannot be versioned; remove %q from the BucketClass", name, err, config.KeyVersioning)
			}
			return err
		}
	}
	if q := bc.Quota; q != nil {
		if err := be.mgmt.SetBucketQuota(ctx, name, q.BlockHard, q.InodeHard); err != nil {
			return err
		}
	}
	return nil
}

// DriverDeleteBucket implements cosi.ProvisionerServer.
//
// Non-empty buckets are refused with FailedPrecondition: S3DS cannot delete
// them, and the driver never purges data (a bucket may map onto an EXAScaler
// directory also used over NFS/SMB). The sidecar retries until the bucket is
// emptied or the Bucket's deletionPolicy is changed to Retain.
func (d *Driver) DriverDeleteBucket(ctx context.Context, req *cosi.DriverDeleteBucketRequest) (*cosi.DriverDeleteBucketResponse, error) {
	name := strings.TrimSpace(req.GetBucketId())
	log := d.log.With("op", "DeleteBucket", "bucket", name)
	if name == "" {
		return nil, invalidArgument("bucket_id is required")
	}
	conn, err := config.ParseConnection(req.GetDeleteContext())
	if err != nil {
		return nil, toStatus("DeleteBucket", err)
	}
	hasQuota := strings.TrimSpace(req.GetDeleteContext()[config.KeyQuotaBlockHard]) != ""

	gone, err := d.deleteBucket(ctx, conn, name, hasQuota)
	if err != nil {
		log.Error("delete bucket failed", "error", err)
		return nil, toStatus("DeleteBucket "+name, err)
	}
	if gone {
		log.Info("bucket already deleted")
	} else {
		log.Info("bucket deleted")
	}
	return &cosi.DriverDeleteBucketResponse{}, nil
}

func (d *Driver) deleteBucket(ctx context.Context, conn *config.Connection, name string, hasQuota bool) (alreadyGone bool, err error) {
	be, err := d.connect(ctx, conn)
	if err != nil {
		return false, err
	}
	ctx, unlock, err := d.lockBucket(ctx, conn, name)
	if err != nil {
		return false, err
	}
	defer unlock()

	if err := be.s3.HeadBucket(ctx, name); err != nil {
		if s3api.IsNoSuchBucket(err) {
			return true, nil
		}
		return false, err
	}
	empty, err := be.s3.IsEmpty(ctx, name)
	if err != nil {
		return false, err
	}
	if !empty {
		return false, failedPrecondition("bucket %q is not empty: S3DS only deletes empty buckets and this driver never purges data; "+
			"empty the bucket, or set the Bucket's deletionPolicy to Retain", name)
	}
	if err := refuseWhileGranted(ctx, be, name); err != nil {
		return false, err
	}

	// DeleteBucket does not list the bucket policy among the settings it
	// removes, so drop it explicitly.
	if err := be.s3.DeletePolicy(ctx, name); err != nil && !s3api.IsNoSuchBucket(err) {
		return false, err
	}
	if hasQuota {
		if err := be.mgmt.ClearBucketQuota(ctx, name); err != nil && !mgmt.IsNotFound(err) {
			return false, err
		}
	}
	if err := be.s3.DeleteBucket(ctx, name); err != nil {
		if s3api.IsNoSuchBucket(err) {
			return true, nil
		}
		if s3api.HasCode(err, "BucketNotEmpty") {
			return false, failedPrecondition("bucket %q received new objects during deletion; empty it or set deletionPolicy to Retain", name)
		}
		return false, err
	}
	return false, nil
}

// refuseWhileGranted fails while the bucket policy still grants access to a
// sub-user that exists: deleting the bucket first would leave its keys valid
// and, once the COSI Bucket object is gone too, hard to revoke. The sidecar
// retries until the BucketAccesses are deleted. Statements naming users that
// no longer exist do not block (they go with the bucket).
func refuseWhileGranted(ctx context.Context, be *backend, bucket string) error {
	raw, err := be.s3.GetPolicy(ctx, bucket)
	if err != nil {
		if s3api.IsNoSuchBucket(err) {
			return nil
		}
		return err
	}
	doc, err := policy.Parse(raw)
	if err != nil {
		return failedPrecondition("bucket %q: existing policy is not valid JSON: %v", bucket, err)
	}
	managed := doc.Managed()
	if len(managed) == 0 {
		return nil
	}
	keys, err := be.mgmt.List(ctx)
	if err != nil {
		return err
	}
	byUUID := make(map[string]string, len(keys))
	for _, k := range keys {
		byUUID[k.UUID] = k.AccessKey
	}
	var live []string
	for _, st := range managed {
		for _, uuid := range st.Principals {
			if ak, ok := byUUID[uuid]; ok {
				live = append(live, ak)
			}
		}
	}
	if len(live) == 0 {
		return nil
	}
	slices.Sort(live)
	live = slices.Compact(live)
	return failedPrecondition("bucket %q still grants access to %d sub-user(s) created by this driver (%s): "+
		"delete its BucketAccesses first, so their keys are revoked before the bucket goes", bucket, len(live), strings.Join(live, ", "))
}

package driver

import (
	"context"
	"errors"
	"strings"

	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/kube"
	"github.com/DDNStorage/exa-cosi-driver/internal/policy"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/mgmt"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/s3api"
)

// Keys of the "s3" credentials map read by the v0.2.2 sidecar to build the
// BucketInfo Secret.
const (
	credAccessKeyID     = "accessKeyID"
	credAccessSecretKey = "accessSecretKey"
	credEndpoint        = "endpoint"
	credRegion          = "region"
)

// SubUserTag returns the S3DS tag of the sub-user backing a BucketAccess. The
// sidecar names accounts "ba-<BucketAccess UID>", so tags are unique and
// stable across retries.
func SubUserTag(accountName string) string {
	return SubUserTagPrefix + accountName
}

// DriverGrantBucketAccess implements cosi.ProvisionerServer.
//
// It creates (or reuses, on retry) the sub-user tagged "cosi-<account name>",
// re-enables it if needed, and upserts its statement in the bucket policy.
// The returned account_id is the sub-user accesskey.
func (d *Driver) DriverGrantBucketAccess(ctx context.Context, req *cosi.DriverGrantBucketAccessRequest) (*cosi.DriverGrantBucketAccessResponse, error) {
	bucket := strings.TrimSpace(req.GetBucketId())
	account := strings.TrimSpace(req.GetName())
	log := d.log.With("op", "GrantBucketAccess", "bucket", bucket, "account", account)
	switch {
	case bucket == "":
		return nil, invalidArgument("bucket_id is required")
	case account == "":
		return nil, invalidArgument("name is required")
	}
	switch req.GetAuthenticationType() {
	case cosi.AuthenticationType_Key, cosi.AuthenticationType_UnknownAuthenticationType:
	default:
		return nil, invalidArgument("authentication type %s is not supported: S3DS only offers key authentication (no IAM/STS)", req.GetAuthenticationType())
	}
	bac, err := config.ParseBucketAccessClass(req.GetParameters())
	if err != nil {
		return nil, toStatus("GrantBucketAccess", err)
	}
	conn, err := d.bucketConnection(ctx, bucket)
	if err != nil {
		return nil, toStatus("GrantBucketAccess", err)
	}

	user, err := d.grant(ctx, conn, bucket, account, bac.AccessMode)
	if err != nil {
		log.Error("grant failed", "error", err)
		return nil, toStatus("GrantBucketAccess "+bucket, err)
	}
	log.Info("access granted", "accessKey", user.AccessKey, "mode", bac.AccessMode)
	return &cosi.DriverGrantBucketAccessResponse{
		AccountId: user.AccessKey,
		Credentials: map[string]*cosi.CredentialDetails{
			"s3": {Secrets: map[string]string{
				credAccessKeyID:     user.AccessKey,
				credAccessSecretKey: user.SecretKey,
				credEndpoint:        conn.S3Endpoint,
				credRegion:          conn.Region,
			}},
		},
	}, nil
}

func (d *Driver) grant(ctx context.Context, conn *config.Connection, bucket, account string, mode config.AccessMode) (mgmt.AccessKey, error) {
	be, err := d.connect(ctx, conn)
	if err != nil {
		return mgmt.AccessKey{}, err
	}
	defer d.lockBucket(conn, bucket)()

	root, err := be.rootUser(ctx)
	if err != nil {
		return mgmt.AccessKey{}, err
	}
	if err := be.s3.HeadBucket(ctx, bucket); err != nil {
		if s3api.IsNoSuchBucket(err) {
			return mgmt.AccessKey{}, failedPrecondition("bucket %q does not exist on S3DS", bucket)
		}
		return mgmt.AccessKey{}, err
	}

	user, err := ensureSubUser(ctx, be, root.UUID, SubUserTag(account))
	if err != nil {
		return mgmt.AccessKey{}, err
	}

	actions := policy.ActionsReadWrite
	if mode == config.AccessReadOnly {
		actions = policy.ActionsReadOnly
	}
	raw, err := be.s3.GetPolicy(ctx, bucket)
	if err != nil {
		return mgmt.AccessKey{}, err
	}
	doc, err := policy.Parse(raw)
	if err != nil {
		return mgmt.AccessKey{}, failedPrecondition("bucket %q: existing policy is not valid JSON: %v", bucket, err)
	}
	changed, err := doc.Upsert(policy.NewStatement(user.AccessKey, user.UUID, bucket, actions))
	if err != nil {
		return mgmt.AccessKey{}, err
	}
	if changed {
		out, err := doc.Marshal()
		if err != nil {
			return mgmt.AccessKey{}, err
		}
		if err := be.s3.PutPolicy(ctx, bucket, out); err != nil {
			return mgmt.AccessKey{}, err
		}
	}
	return user, nil
}

// ensureSubUser returns the enabled sub-user tagged tag, creating it if
// needed. Tags are looked up in the root user's listing; S3DS does not
// document tag uniqueness, so duplicates are reported rather than guessed.
func ensureSubUser(ctx context.Context, be *backend, rootUUID, tag string) (mgmt.AccessKey, error) {
	keys, err := be.mgmt.List(ctx)
	if err != nil {
		return mgmt.AccessKey{}, err
	}
	var matches []mgmt.AccessKey
	for _, k := range keys {
		if k.Tag != tag {
			continue
		}
		if !k.IsSubUserOf(rootUUID) {
			return mgmt.AccessKey{}, failedPrecondition("tag %q is already used by %s user %s that is not a sub-user of this root user", tag, k.UserType, k.AccessKey)
		}
		matches = append(matches, k)
	}

	var user mgmt.AccessKey
	switch len(matches) {
	case 0:
		user, err = be.mgmt.CreateSubUser(ctx, tag)
		if err != nil {
			return mgmt.AccessKey{}, err
		}
		if !user.IsSubUserOf(rootUUID) {
			return mgmt.AccessKey{}, errors.New("S3DS returned an unexpected user for sub-user creation (type " + user.UserType + ")")
		}
	case 1:
		user = matches[0]
		if !user.Enabled {
			if err := be.mgmt.SetEnabled(ctx, user.AccessKey, true); err != nil {
				return mgmt.AccessKey{}, err
			}
			user.Enabled = true
		}
	default:
		return mgmt.AccessKey{}, failedPrecondition("%d sub-users share tag %q; remove the extra ones in S3DS", len(matches), tag)
	}
	if user.AccessKey == "" || user.SecretKey == "" || user.UUID == "" {
		return mgmt.AccessKey{}, failedPrecondition("S3DS returned incomplete details for sub-user %q", tag)
	}
	return user, nil
}

// DriverRevokeBucketAccess implements cosi.ProvisionerServer.
//
// It removes the account's bucket-policy statement first (cutting access),
// then disables and deletes the sub-user. Every step tolerates "already done".
// Only sub-users of the bucket's root user carrying the driver tag prefix are
// ever modified.
func (d *Driver) DriverRevokeBucketAccess(ctx context.Context, req *cosi.DriverRevokeBucketAccessRequest) (*cosi.DriverRevokeBucketAccessResponse, error) {
	bucket := strings.TrimSpace(req.GetBucketId())
	account := strings.TrimSpace(req.GetAccountId())
	log := d.log.With("op", "RevokeBucketAccess", "bucket", bucket, "accessKey", account)
	switch {
	case bucket == "":
		return nil, invalidArgument("bucket_id is required")
	case account == "":
		return nil, invalidArgument("account_id is required")
	}
	conn, err := d.bucketConnection(ctx, bucket)
	if err != nil {
		return nil, toStatus("RevokeBucketAccess", err)
	}
	if err := d.revoke(ctx, conn, bucket, account); err != nil {
		log.Error("revoke failed", "error", err)
		return nil, toStatus("RevokeBucketAccess "+bucket, err)
	}
	log.Info("access revoked")
	return &cosi.DriverRevokeBucketAccessResponse{}, nil
}

func (d *Driver) revoke(ctx context.Context, conn *config.Connection, bucket, accessKey string) error {
	be, err := d.connect(ctx, conn)
	if err != nil {
		return err
	}
	defer d.lockBucket(conn, bucket)()

	root, err := be.rootUser(ctx)
	if err != nil {
		return err
	}
	keys, err := be.mgmt.List(ctx)
	if err != nil {
		return err
	}
	var user *mgmt.AccessKey
	for i := range keys {
		if keys[i].AccessKey == accessKey {
			user = &keys[i]
			break
		}
	}
	if user != nil && (!user.IsSubUserOf(root.UUID) || !strings.HasPrefix(user.Tag, SubUserTagPrefix)) {
		return failedPrecondition("refusing to revoke %s: it is not a sub-user created by this driver (type %s, tag %q)", accessKey, user.UserType, user.Tag)
	}

	uuid := ""
	if user != nil {
		uuid = user.UUID
	}
	if err := removeStatement(ctx, be, bucket, accessKey, uuid); err != nil {
		return err
	}

	if user == nil {
		return nil
	}
	if user.Enabled {
		if err := be.mgmt.SetEnabled(ctx, user.AccessKey, false); err != nil && !mgmt.IsNotFound(err) {
			return err
		}
	}
	if err := be.mgmt.Delete(ctx, user.AccessKey); err != nil && !mgmt.IsNotFound(err) {
		return err
	}
	return nil
}

func removeStatement(ctx context.Context, be *backend, bucket, accessKey, uuid string) error {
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
	if !doc.Remove(accessKey, uuid) {
		return nil
	}
	if doc.Empty() {
		return be.s3.DeletePolicy(ctx, bucket)
	}
	out, err := doc.Marshal()
	if err != nil {
		return err
	}
	return be.s3.PutPolicy(ctx, bucket, out)
}

// bucketConnection reads the connection settings from the COSI Bucket object.
// The v0.2.2 sidecar sends no parameters on revoke, and grant must act as the
// root user owning the bucket, so both use the BucketClass copy stored in
// Bucket.spec.parameters.
func (d *Driver) bucketConnection(ctx context.Context, bucketID string) (*config.Connection, error) {
	params, err := d.kube.BucketParameters(ctx, Name, bucketID)
	if err != nil {
		if errors.Is(err, kube.ErrNotFound) {
			return nil, failedPrecondition("cannot find the connection settings: %v", err)
		}
		return nil, err
	}
	return config.ParseConnection(params)
}

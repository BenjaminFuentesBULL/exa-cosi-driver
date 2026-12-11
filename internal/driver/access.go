package driver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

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
		return nil, toStatus("GrantBucketAccess", noConnection(err))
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
	ctx, unlock, err := d.lockBucket(ctx, conn, bucket)
	if err != nil {
		return mgmt.AccessKey{}, err
	}
	defer unlock()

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
	stmt := policy.NewStatement(user.AccessKey, user.UUID, bucket, actions)
	err = editPolicy(ctx, be, bucket, func(doc *policy.Document) (bool, error) { return doc.Upsert(stmt) })
	if err != nil {
		return mgmt.AccessKey{}, err
	}
	return user, nil
}

// policyWriteAttempts bounds editPolicy's write-then-verify cycles.
const policyWriteAttempts = 4

// editPolicy applies edit to the bucket policy and writes it back, then reads
// it again until edit reports nothing left to change: the re-read verifies
// that the write was not lost to a concurrent writer (an administrator, or
// another driver process without the shared lock). It fails after
// policyWriteAttempts writes; the sidecar retries.
func editPolicy(ctx context.Context, be *backend, bucket string, edit func(*policy.Document) (bool, error)) error {
	for attempt := range policyWriteAttempts + 1 {
		raw, err := be.s3.GetPolicy(ctx, bucket)
		if err != nil {
			return err
		}
		doc, err := policy.Parse(raw)
		if err != nil {
			return failedPrecondition("bucket %q: existing policy is not valid JSON: %v", bucket, err)
		}
		changed, err := edit(doc)
		if err != nil || !changed {
			return err
		}
		if attempt == policyWriteAttempts {
			break
		}
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
			}
		}
		if err := writePolicy(ctx, be, bucket, doc); err != nil {
			return err
		}
	}
	return aborted("bucket %q: the policy kept changing under the driver (%d writes overwritten): another writer is editing it", bucket, policyWriteAttempts)
}

// writePolicy stores doc as the bucket policy, or deletes the policy if doc
// has no statement left.
//
// S3DS refuses a whole policy as soon as one principal names a deleted user.
// Such a principal can be left by another tool that edits the policy (the
// driver removes its own statements before deleting a sub-user), and would
// then block every grant and revoke on the bucket. On that refusal,
// writePolicy drops the principals that are not users of the root user, in any
// statement, and writes once more. Principals of other root users cannot be
// checked with the root user's keys: they are dropped too, but only once S3DS
// has refused the policy, which means at least one principal is invalid.
func writePolicy(ctx context.Context, be *backend, bucket string, doc *policy.Document) error {
	err := putOrDeletePolicy(ctx, be, bucket, doc)
	if !s3api.IsInvalidPrincipal(err) {
		return err
	}
	keys, lerr := be.mgmt.List(ctx)
	if lerr != nil {
		return err
	}
	known := make(map[string]bool, len(keys))
	for _, k := range keys {
		if k.UUID != "" {
			known[k.UUID] = true
		}
	}
	dropped, perr := doc.PruneUnknownPrincipals(func(uuid string) bool { return known[uuid] })
	if perr != nil || len(dropped) == 0 {
		return err
	}
	for _, p := range dropped {
		be.log.Warn("dropped bucket-policy principal that names no existing user",
			"bucket", bucket, "sid", p.Sid, "principal", p.Principal)
	}
	return putOrDeletePolicy(ctx, be, bucket, doc)
}

func putOrDeletePolicy(ctx context.Context, be *backend, bucket string, doc *policy.Document) error {
	if doc.Empty() {
		return be.s3.DeletePolicy(ctx, bucket)
	}
	out, err := doc.Marshal()
	if err != nil {
		return err
	}
	return be.s3.PutPolicy(ctx, bucket, out)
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
	if errors.Is(err, kube.ErrNotFound) {
		// The COSI Bucket object is gone (bucket deleted out of band, or a
		// finalizer removed by hand): find the root user owning the sub-user
		// among this driver's BucketClasses, so its keys do not outlive the
		// access.
		conn, err = d.connectionOwning(ctx, account)
		if err == nil && conn == nil {
			log.Warn("COSI Bucket object not found and no BucketClass of this driver has this sub-user: nothing to revoke")
			return &cosi.DriverRevokeBucketAccessResponse{}, nil
		}
		if err == nil {
			log.Info("COSI Bucket object not found: revoking through the BucketClass whose root user owns the sub-user")
		}
	}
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
	ctx, unlock, err := d.lockBucket(ctx, conn, bucket)
	if err != nil {
		return err
	}
	defer unlock()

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
	err := editPolicy(ctx, be, bucket, func(doc *policy.Document) (bool, error) { return doc.Remove(accessKey, uuid), nil })
	if s3api.IsNoSuchBucket(err) {
		return nil
	}
	return err
}

// bucketConnection reads the connection settings from the COSI Bucket object.
// The v0.2.2 sidecar sends no parameters on revoke, and grant must act as the
// root user owning the bucket, so both use the BucketClass copy stored in
// Bucket.spec.parameters. A missing Bucket object matches kube.ErrNotFound.
func (d *Driver) bucketConnection(ctx context.Context, bucketID string) (*config.Connection, error) {
	params, err := d.kube.BucketParameters(ctx, Name, bucketID)
	if err != nil {
		return nil, err
	}
	return config.ParseConnection(params)
}

// noConnection turns a missing COSI Bucket object into a FailedPrecondition.
func noConnection(err error) error {
	if errors.Is(err, kube.ErrNotFound) {
		return failedPrecondition("cannot find the connection settings: %v", err)
	}
	return err
}

// connectionOwning returns the connection of the first BucketClass of this
// driver whose root user has accessKey as a sub-user, or nil if none has it.
// Each root user is asked once. An unreachable or misconfigured class is an
// error (the sidecar retries) rather than a silent "not found".
func (d *Driver) connectionOwning(ctx context.Context, accessKey string) (*config.Connection, error) {
	classes, err := d.kube.ClassParameters(ctx, Name)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var errs []error
	for _, params := range classes {
		conn, err := config.ParseConnection(params)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		id := conn.MgmtEndpoint + "|" + conn.RootUserSecretNamespace + "/" + conn.RootUserSecretName
		if seen[id] {
			continue
		}
		seen[id] = true
		be, err := d.connect(ctx, conn)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		root, err := be.rootUser(ctx)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		keys, err := be.mgmt.List(ctx)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, k := range keys {
			if k.AccessKey == accessKey && k.IsSubUserOf(root.UUID) {
				return conn, nil
			}
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("COSI Bucket object not found, and %d BucketClass(es) of this driver could not be searched for the sub-user: %w", len(errs), errors.Join(errs...))
	}
	return nil, nil
}

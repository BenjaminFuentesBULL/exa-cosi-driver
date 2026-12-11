// Package driver implements the COSI v1alpha1 Identity and Provisioner gRPC
// services for EXAScaler S3 Data Services (S3DS).
//
// Tenancy model: each BucketClass names one S3DS root user (keys in a
// Kubernetes Secret). Buckets are owned by that root user. Each BucketAccess
// becomes a dedicated sub-user of the same root user, granted access through a
// statement in the bucket policy. The driver never needs the S3DS admin
// password.
package driver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/keylock"
	"github.com/DDNStorage/exa-cosi-driver/internal/kube"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/mgmt"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/s3api"
)

// Name is the COSI driver name. It must never change once BucketClasses
// reference it.
const Name = "exa.cosi.ddn.com"

// SubUserTagPrefix prefixes the tag of every sub-user the driver creates. The
// driver refuses to modify or delete users without it.
const SubUserTagPrefix = "cosi-"

// Keys read from the root user Secret. The AWS-style names are accepted as
// aliases so an existing credentials Secret can be reused.
var (
	secretAccessKeyNames = []string{"accessKey", "AWS_ACCESS_KEY_ID"}
	secretSecretKeyNames = []string{"secretKey", "AWS_SECRET_ACCESS_KEY"}
)

// CASecretKey is the key holding the PEM CA bundle in the TLS CA Secret.
const CASecretKey = "ca.crt"

// Driver serves the COSI Identity and Provisioner services.
type Driver struct {
	cosi.UnimplementedIdentityServer
	cosi.UnimplementedProvisionerServer

	kube   kube.Reader
	log    *slog.Logger
	locks  *keylock.Locker
	shared SharedLocker
}

// SharedLocker serializes work on one key across driver processes (see
// internal/lease). Acquire returns a context cancelled if the lock is lost.
type SharedLocker interface {
	Acquire(ctx context.Context, key string) (context.Context, func(), error)
}

// Option configures a Driver.
type Option func(*Driver)

// WithSharedLocker makes bucket-policy and sub-user changes mutually
// exclusive across driver processes, not only within this one.
func WithSharedLocker(l SharedLocker) Option { return func(d *Driver) { d.shared = l } }

// New returns a Driver.
func New(k kube.Reader, log *slog.Logger, opts ...Option) *Driver {
	d := &Driver{kube: k, log: log, locks: keylock.New()}
	for _, o := range opts {
		o(d)
	}
	return d
}

// DriverGetInfo implements cosi.IdentityServer.
func (d *Driver) DriverGetInfo(context.Context, *cosi.DriverGetInfoRequest) (*cosi.DriverGetInfoResponse, error) {
	return &cosi.DriverGetInfoResponse{Name: Name}, nil
}

// backend is one S3DS cluster seen as one root user.
type backend struct {
	conn      *config.Connection
	accessKey string
	s3        *s3api.Client
	mgmt      *mgmt.Client
	log       *slog.Logger
}

func (d *Driver) connect(ctx context.Context, conn *config.Connection) (*backend, error) {
	data, err := d.kube.Secret(ctx, conn.RootUserSecretNamespace, conn.RootUserSecretName)
	if err != nil {
		return nil, wrapPrecondition(err, "read root user Secret")
	}
	ak, err := secretValue(data, secretAccessKeyNames)
	if err != nil {
		return nil, failedPrecondition("root user Secret %s/%s: %v", conn.RootUserSecretNamespace, conn.RootUserSecretName, err)
	}
	sk, err := secretValue(data, secretSecretKeyNames)
	if err != nil {
		return nil, failedPrecondition("root user Secret %s/%s: %v", conn.RootUserSecretNamespace, conn.RootUserSecretName, err)
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: conn.InsecureSkipVerify} //nolint:gosec // opt-in, lab only
	if conn.TLSCASecretName != "" {
		caData, err := d.kube.Secret(ctx, conn.TLSCASecretNamespace, conn.TLSCASecretName)
		if err != nil {
			return nil, wrapPrecondition(err, "read TLS CA Secret")
		}
		pem := caData[CASecretKey]
		if len(pem) == 0 {
			return nil, failedPrecondition("TLS CA Secret %s/%s has no %q key", conn.TLSCASecretNamespace, conn.TLSCASecretName, CASecretKey)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, failedPrecondition("TLS CA Secret %s/%s: no valid PEM certificate in %q", conn.TLSCASecretNamespace, conn.TLSCASecretName, CASecretKey)
		}
		tlsCfg.RootCAs = pool
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg
	httpClient := &http.Client{Transport: transport, Timeout: 60 * time.Second}

	return &backend{
		conn:      conn,
		accessKey: ak,
		s3: s3api.New(s3api.Options{
			Endpoint: conn.S3Endpoint, Region: conn.Region,
			AccessKey: ak, SecretKey: sk, HTTPClient: httpClient,
		}),
		mgmt: mgmt.New(conn.MgmtEndpoint, ak, sk, httpClient),
		log:  d.log,
	}, nil
}

// rootUser returns the authenticated user and checks it is a root user:
// sub-users cannot create buckets or manage other users.
func (b *backend) rootUser(ctx context.Context) (mgmt.AccessKey, error) {
	self, err := b.mgmt.Self(ctx)
	if err != nil {
		return mgmt.AccessKey{}, err
	}
	if mgmt.NormalizeUserType(self.UserType) != mgmt.UserTypeRoot {
		return mgmt.AccessKey{}, failedPrecondition("accesskey %s is a %s, the driver needs an S3DS root user", self.AccessKey, self.UserType)
	}
	if self.UUID == "" {
		return mgmt.AccessKey{}, failedPrecondition("S3DS returned no uuid for root user %s", self.AccessKey)
	}
	return self, nil
}

// lockBucket serializes the read-modify-write cycles on one bucket (its
// policy, its sub-users): within this process with a mutex, and across
// processes with the shared locker if configured. The work must use the
// returned context, cancelled if the shared lock is lost.
func (d *Driver) lockBucket(ctx context.Context, conn *config.Connection, bucket string) (context.Context, func(), error) {
	key := conn.S3Endpoint + "|" + bucket
	unlock := d.locks.Lock(key)
	if d.shared == nil {
		return ctx, unlock, nil
	}
	lctx, release, err := d.shared.Acquire(ctx, key)
	if err != nil {
		unlock()
		return nil, nil, err
	}
	return lctx, func() { release(); unlock() }, nil
}

func secretValue(data map[string][]byte, names []string) (string, error) {
	for _, n := range names {
		if v := string(data[n]); v != "" {
			return v, nil
		}
	}
	return "", fmt.Errorf("missing key %q", names[0])
}

func wrapPrecondition(err error, what string) error {
	if errors.Is(err, kube.ErrNotFound) {
		return failedPrecondition("%s: %v", what, err)
	}
	return fmt.Errorf("%s: %w", what, err)
}

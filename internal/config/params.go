// Package config parses and validates the BucketClass and BucketAccessClass
// parameters understood by the driver.
//
// Connection settings live on the BucketClass only. The COSI v1alpha1 sidecar
// (v0.2.2) sends no parameters with DriverRevokeBucketAccess, so the driver
// always reads the connection from the Bucket object (whose spec.parameters is
// a copy of the BucketClass parameters). Grant and revoke therefore use the
// same root user that owns the bucket, which is also the only user allowed to
// edit its bucket policy.
package config

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Parameter keys accepted on a BucketClass.
const (
	KeyS3Endpoint              = "s3Endpoint"
	KeyMgmtEndpoint            = "mgmtEndpoint"
	KeyRegion                  = "region"
	KeyRootUserSecretName      = "rootUserSecretName"
	KeyRootUserSecretNamespace = "rootUserSecretNamespace"
	KeyTLSCASecretName         = "tlsCASecretName"
	KeyTLSCASecretNamespace    = "tlsCASecretNamespace"
	KeyInsecureSkipVerify      = "insecureSkipVerify"
	KeyBucketDirectory         = "bucketDirectory"
	KeyQuotaBlockHard          = "quotaBlockHard"
	KeyQuotaInodeHard          = "quotaInodeHard"
	KeyObjectOwnership         = "objectOwnership"
	KeyVersioning              = "versioning"
)

// Parameter keys accepted on a BucketAccessClass.
const (
	KeyAccessMode = "accessMode"
)

// Object ownership values (S3 PutBucketOwnershipControls), plus "None" to
// leave the S3DS default untouched.
const (
	OwnershipBucketOwnerEnforced  = "BucketOwnerEnforced"
	OwnershipBucketOwnerPreferred = "BucketOwnerPreferred"
	OwnershipObjectWriter         = "ObjectWriter"
	OwnershipNone                 = "None"
)

// AccessMode is the permission set granted to a BucketAccess.
type AccessMode string

const (
	AccessReadWrite AccessMode = "readwrite"
	AccessReadOnly  AccessMode = "readonly"
)

// Connection is how the driver reaches one S3DS cluster as one root user.
type Connection struct {
	S3Endpoint              string
	MgmtEndpoint            string
	Region                  string
	RootUserSecretName      string
	RootUserSecretNamespace string
	TLSCASecretName         string
	TLSCASecretNamespace    string
	InsecureSkipVerify      bool
}

// Quota is an optional per-bucket Lustre project quota.
type Quota struct {
	BlockHard string // e.g. "10G"; no suffix means kilobytes (S3DS rule)
	InodeHard int64
}

// BucketClass holds every BucketClass parameter.
type BucketClass struct {
	Connection
	BucketDirectory string
	Quota           *Quota
	ObjectOwnership string
	Versioning      bool
}

// BucketAccessClass holds every BucketAccessClass parameter.
type BucketAccessClass struct {
	AccessMode AccessMode
}

// Error is a parameter validation error. The driver maps it to
// codes.InvalidArgument.
type Error struct{ msg string }

func (e *Error) Error() string { return e.msg }

func errorf(format string, args ...any) error {
	return &Error{msg: fmt.Sprintf(format, args...)}
}

var bucketClassKeys = []string{
	KeyS3Endpoint, KeyMgmtEndpoint, KeyRegion,
	KeyRootUserSecretName, KeyRootUserSecretNamespace,
	KeyTLSCASecretName, KeyTLSCASecretNamespace, KeyInsecureSkipVerify,
	KeyBucketDirectory, KeyQuotaBlockHard, KeyQuotaInodeHard,
	KeyObjectOwnership, KeyVersioning,
}

var bucketAccessClassKeys = []string{KeyAccessMode}

// blockHardRE matches the S3DS quota syntax: an integer with an optional
// K/M/G/T/P suffix.
var blockHardRE = regexp.MustCompile(`^[1-9][0-9]*[KMGTP]?$`)

// ParseBucketClass validates BucketClass parameters.
func ParseBucketClass(p map[string]string) (*BucketClass, error) {
	if err := rejectUnknown(p, bucketClassKeys, "BucketClass"); err != nil {
		return nil, err
	}
	conn, err := parseConnection(p)
	if err != nil {
		return nil, err
	}
	bc := &BucketClass{
		Connection:      *conn,
		BucketDirectory: get(p, KeyBucketDirectory),
		ObjectOwnership: OwnershipBucketOwnerEnforced,
	}
	if bc.BucketDirectory != "" && !strings.HasPrefix(bc.BucketDirectory, "/") {
		return nil, errorf("%s must be an absolute path, got %q", KeyBucketDirectory, bc.BucketDirectory)
	}

	block, inode := get(p, KeyQuotaBlockHard), get(p, KeyQuotaInodeHard)
	switch {
	case block == "" && inode == "":
	case block == "" || inode == "":
		return nil, errorf("%s and %s must be set together", KeyQuotaBlockHard, KeyQuotaInodeHard)
	default:
		block = strings.ToUpper(block)
		if !blockHardRE.MatchString(block) {
			return nil, errorf("%s must be a positive integer with an optional K, M, G, T or P suffix, got %q", KeyQuotaBlockHard, block)
		}
		n, err := strconv.ParseInt(inode, 10, 64)
		if err != nil || n <= 0 {
			return nil, errorf("%s must be a positive integer, got %q", KeyQuotaInodeHard, inode)
		}
		bc.Quota = &Quota{BlockHard: block, InodeHard: n}
	}

	if v := get(p, KeyObjectOwnership); v != "" {
		valid := []string{OwnershipBucketOwnerEnforced, OwnershipBucketOwnerPreferred, OwnershipObjectWriter, OwnershipNone}
		if !slices.Contains(valid, v) {
			return nil, errorf("%s must be one of %s, got %q", KeyObjectOwnership, strings.Join(valid, ", "), v)
		}
		bc.ObjectOwnership = v
	}

	switch v := get(p, KeyVersioning); v {
	case "":
	case "Enabled":
		bc.Versioning = true
	default:
		return nil, errorf("%s must be empty or \"Enabled\", got %q", KeyVersioning, v)
	}
	return bc, nil
}

// ParseConnection extracts only the connection settings. It is used on the
// delete and revoke paths, where the full BucketClass was already validated at
// creation time and must not block cleanup if validation rules change later.
func ParseConnection(p map[string]string) (*Connection, error) {
	return parseConnection(p)
}

// ParseBucketAccessClass validates BucketAccessClass parameters.
func ParseBucketAccessClass(p map[string]string) (*BucketAccessClass, error) {
	if err := rejectUnknown(p, bucketAccessClassKeys, "BucketAccessClass"); err != nil {
		return nil, fmt.Errorf("%w (connection settings belong on the BucketClass)", err)
	}
	bac := &BucketAccessClass{AccessMode: AccessReadWrite}
	switch v := AccessMode(get(p, KeyAccessMode)); v {
	case "":
	case AccessReadWrite, AccessReadOnly:
		bac.AccessMode = v
	default:
		return nil, errorf("%s must be %q or %q, got %q", KeyAccessMode, AccessReadWrite, AccessReadOnly, v)
	}
	return bac, nil
}

func parseConnection(p map[string]string) (*Connection, error) {
	c := &Connection{
		S3Endpoint:              get(p, KeyS3Endpoint),
		MgmtEndpoint:            get(p, KeyMgmtEndpoint),
		Region:                  get(p, KeyRegion),
		RootUserSecretName:      get(p, KeyRootUserSecretName),
		RootUserSecretNamespace: get(p, KeyRootUserSecretNamespace),
		TLSCASecretName:         get(p, KeyTLSCASecretName),
		TLSCASecretNamespace:    get(p, KeyTLSCASecretNamespace),
	}
	for key, val := range map[string]string{
		KeyS3Endpoint:              c.S3Endpoint,
		KeyMgmtEndpoint:            c.MgmtEndpoint,
		KeyRegion:                  c.Region,
		KeyRootUserSecretName:      c.RootUserSecretName,
		KeyRootUserSecretNamespace: c.RootUserSecretNamespace,
	} {
		if val == "" {
			return nil, errorf("missing required parameter %q", key)
		}
	}
	for key, val := range map[string]string{KeyS3Endpoint: c.S3Endpoint, KeyMgmtEndpoint: c.MgmtEndpoint} {
		if err := validateEndpoint(val); err != nil {
			return nil, errorf("%s: %v", key, err)
		}
	}
	if (c.TLSCASecretName == "") != (c.TLSCASecretNamespace == "") {
		return nil, errorf("%s and %s must be set together", KeyTLSCASecretName, KeyTLSCASecretNamespace)
	}
	if v := get(p, KeyInsecureSkipVerify); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, errorf("%s must be true or false, got %q", KeyInsecureSkipVerify, v)
		}
		c.InsecureSkipVerify = b
	}
	return c, nil
}

func validateEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https, got %q", raw)
	}
	if u.Host == "" {
		return fmt.Errorf("missing host in %q", raw)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("must not contain a path, got %q", raw)
	}
	return nil
}

func rejectUnknown(p map[string]string, allowed []string, kind string) error {
	var unknown []string
	for k := range p {
		if !slices.Contains(allowed, k) {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return errorf("unknown %s parameter(s): %s", kind, strings.Join(unknown, ", "))
}

func get(p map[string]string, key string) string {
	return strings.TrimSpace(p[key])
}

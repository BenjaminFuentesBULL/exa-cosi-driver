package config

import (
	"errors"
	"maps"
	"testing"
)

func base() map[string]string {
	return map[string]string{
		KeyS3Endpoint:              "https://s3.acme.example",
		KeyMgmtEndpoint:            "https://s3ds-node:8088",
		KeyRegion:                  "acme",
		KeyRootUserSecretName:      "tenant-a",
		KeyRootUserSecretNamespace: "s3ds",
	}
}

func with(kv ...string) map[string]string {
	p := base()
	for i := 0; i < len(kv); i += 2 {
		p[kv[i]] = kv[i+1]
	}
	return p
}

func TestParseBucketClassDefaults(t *testing.T) {
	bc, err := ParseBucketClass(base())
	if err != nil {
		t.Fatal(err)
	}
	if bc.ObjectOwnership != OwnershipBucketOwnerEnforced || bc.Quota != nil || bc.Versioning || bc.InsecureSkipVerify {
		t.Fatalf("unexpected defaults %+v", bc)
	}
}

func TestParseBucketClassFull(t *testing.T) {
	bc, err := ParseBucketClass(with(
		KeyTLSCASecretName, "ca", KeyTLSCASecretNamespace, "s3ds",
		KeyInsecureSkipVerify, "false",
		KeyBucketDirectory, "/exa/a",
		KeyQuotaBlockHard, "500m", KeyQuotaInodeHard, "1000",
		KeyObjectOwnership, OwnershipNone,
		KeyVersioning, "Enabled",
	))
	if err != nil {
		t.Fatal(err)
	}
	if bc.Quota == nil || bc.Quota.BlockHard != "500M" || bc.Quota.InodeHard != 1000 {
		t.Fatalf("quota = %+v", bc.Quota)
	}
	if bc.ObjectOwnership != OwnershipNone || !bc.Versioning || bc.BucketDirectory != "/exa/a" {
		t.Fatalf("parsed %+v", bc)
	}
}

func TestParseBucketClassErrors(t *testing.T) {
	cases := map[string]map[string]string{
		"unknown key":      with("endpoint", "x"),
		"bad scheme":       with(KeyS3Endpoint, "s3.acme.example"),
		"path in endpoint": with(KeyMgmtEndpoint, "https://h:8088/mgmt"),
		"ca half set":      with(KeyTLSCASecretName, "ca"),
		"bad bool":         with(KeyInsecureSkipVerify, "yes please"),
		"quota no inode":   with(KeyQuotaBlockHard, "1G"),
		"quota zero":       with(KeyQuotaBlockHard, "0", KeyQuotaInodeHard, "1"),
		"quota bad unit":   with(KeyQuotaBlockHard, "1GB", KeyQuotaInodeHard, "1"),
		"inode not int":    with(KeyQuotaBlockHard, "1G", KeyQuotaInodeHard, "many"),
		"ownership":        with(KeyObjectOwnership, "Mine"),
		"versioning":       with(KeyVersioning, "Suspended"),
		"relative dir":     with(KeyBucketDirectory, "exa/a"),
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseBucketClass(p)
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("err = %v, want *config.Error", err)
			}
		})
	}
	for _, k := range []string{KeyS3Endpoint, KeyMgmtEndpoint, KeyRegion, KeyRootUserSecretName, KeyRootUserSecretNamespace} {
		p := maps.Clone(base())
		delete(p, k)
		if _, err := ParseBucketClass(p); err == nil {
			t.Errorf("missing %s accepted", k)
		}
	}
}

func TestParseConnectionIgnoresBucketSettings(t *testing.T) {
	// Delete/revoke must not fail on BucketClass-only keys.
	if _, err := ParseConnection(with(KeyQuotaBlockHard, "garbage")); err != nil {
		t.Fatal(err)
	}
}

func TestParseBucketAccessClass(t *testing.T) {
	bac, err := ParseBucketAccessClass(nil)
	if err != nil || bac.AccessMode != AccessReadWrite {
		t.Fatalf("default = %+v, %v", bac, err)
	}
	bac, err = ParseBucketAccessClass(map[string]string{KeyAccessMode: "readonly"})
	if err != nil || bac.AccessMode != AccessReadOnly {
		t.Fatalf("readonly = %+v, %v", bac, err)
	}
	for _, p := range []map[string]string{{KeyAccessMode: "admin"}, {KeyS3Endpoint: "http://x"}} {
		_, err := ParseBucketAccessClass(p)
		var cfgErr *Error
		if !errors.As(err, &cfgErr) {
			t.Fatalf("%v: err = %v", p, err)
		}
	}
}

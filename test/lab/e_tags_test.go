//go:build lab

package lab

import (
	"crypto/rand"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/driver"
)

// E01 (R4): the exact tag format the sidecar produces is accepted and stored
// unchanged, so lookups by tag find it again.
func TestE01_TagFormat(t *testing.T) {
	check(t, "E01", "Tags", "Tag cosi-ba-<uuid> (real sidecar format) is accepted and stored verbatim")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "e01", nil)
	var u [16]byte
	_, _ = rand.Read(u[:])
	account := fmt.Sprintf("ba-%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])

	a, err := grant(ctx, d, name, account, config.AccessReadWrite)
	if err != nil {
		t.Fatalf("grant with account %s: %v", account, err)
	}
	t.Cleanup(func() { dropSubUser(env.A.Root, a.AK) })
	if got := subUsers(t, env.A.Root)[a.AK].Tag; got != driver.SubUserTag(account) {
		t.Errorf("stored tag %q, want %q", got, driver.SubUserTag(account))
	}
	again, err := grant(ctx, d, name, account, config.AccessReadWrite)
	if err != nil || again.AK != a.AK {
		t.Errorf("retry did not find the sub-user by its tag: %v %v", again.AK, err)
	}
	note(t, "tag length %d accepted", len(driver.SubUserTag(account)))
}

// E02 (R3): two sub-users sharing a tag under one root user are never
// guessed between.
func TestE02_DuplicateTag(t *testing.T) {
	check(t, "E02", "Tags", "Duplicate tags under one root user are refused (by S3DS or by the driver)")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "e02", nil)
	account := accountName()
	tag := driver.SubUserTag(account)
	first := rawSubUser(t, env.A.Root, tag)

	second, err := mg(env.A.Root).CreateSubUser(ctx, tag)
	if err != nil {
		note(t, "S3DS refuses a second sub-user with the same tag (%s): tags are unique per root user", errCode(err))
		a, err := grant(ctx, d, name, account, config.AccessReadWrite)
		if err != nil {
			t.Fatalf("grant reusing the existing tagged sub-user: %v", err)
		}
		if a.AK != first.AccessKey {
			dropSubUser(env.A.Root, a.AK)
			t.Errorf("grant did not reuse the sub-user carrying its tag")
		}
		return
	}
	register(second.SecretKey)
	t.Cleanup(func() { dropSubUser(env.A.Root, second.AccessKey) })
	note(t, "S3DS accepts two sub-users with the same tag: the driver must detect it")
	a, err := grant(ctx, d, name, account, config.AccessReadWrite)
	if err == nil {
		dropSubUser(env.A.Root, a.AK)
		t.Fatalf("grant picked one of two sub-users sharing tag %q", tag)
	}
	wantCode(t, "grant with a duplicated tag", err, codes.FailedPrecondition)
}

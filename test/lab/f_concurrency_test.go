//go:build lab

package lab

import (
	"slices"
	"sync"
	"testing"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/driver"
	"github.com/DDNStorage/exa-cosi-driver/internal/lease"
	"github.com/DDNStorage/exa-cosi-driver/internal/policy"
)

// grantMany grants n accesses in parallel, spread over the given drivers.
func grantMany(t *testing.T, drivers []*driver.Driver, bucket string, n int) ([]access, []error) {
	t.Helper()
	ctx := ctxT(t)
	out := make([]access, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			mode := config.AccessReadWrite
			if i%2 == 1 {
				mode = config.AccessReadOnly
			}
			out[i], errs[i] = grant(ctx, drivers[i%len(drivers)], bucket, accountName(), mode)
		})
	}
	wg.Wait()
	for _, a := range out {
		if a.AK != "" {
			t.Cleanup(func() { dropSubUser(env.A.Root, a.AK) })
		}
	}
	return out, errs
}

// F01: parallel grants and revokes on one bucket through one driver.
func TestF01_ParallelGrantsAndRevokes(t *testing.T) {
	check(t, "F01", "Concurrency", "Parallel grants then revokes on one bucket keep the policy consistent")
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "f01", nil)
	n := env.ManyGrants
	accs, errs := grantMany(t, []*driver.Driver{d}, name, n)
	for i, err := range errs {
		if err != nil {
			t.Errorf("grant %d: %v", i, err)
		}
	}
	sids := statementSids(t, env.A.Root, name)
	if len(sids) != n {
		t.Errorf("%d statements after %d parallel grants", len(sids), n)
	}
	for _, a := range accs {
		if a.AK == "" {
			continue
		}
		if !slices.Contains(sids, policy.SidFor(a.AK)) {
			t.Errorf("statement of %s missing", a.AK)
		}
		mustOK(t, "granted key HeadBucket", head(ctx, a.creds, name))
	}

	var wg sync.WaitGroup
	for _, a := range accs {
		if a.AK == "" {
			continue
		}
		wg.Go(func() { mustOK(t, "revoke "+a.AK, revoke(ctx, d, name, a.AK)) })
	}
	wg.Wait()
	if p := policyOf(t, env.A.Root, name); p != "" {
		t.Errorf("policy not empty after revoking all: %s", p)
	}
	users := subUsers(t, env.A.Root)
	for _, a := range accs {
		if _, ok := users[a.AK]; ok {
			t.Errorf("sub-user %s left after revoke", a.AK)
		}
	}
}

// F02: two driver processes at once (leader hand-over overlap, or two
// releases sharing a root user). Each driver locks buckets in memory only.
func TestF02_TwoDriverInstances(t *testing.T) {
	check(t, "F02", "Concurrency", "Two driver instances granting and revoking on the same bucket at the same time")

	t.Run("shared Lease lock (production setup)", func(t *testing.T) {
		store := lease.NewMemoryStore()
		d1 := newDriver(driver.WithSharedLocker(lease.New(store, "lab-1", logger)))
		d2 := newDriver(driver.WithSharedLocker(lease.New(store, "lab-2", logger)))
		lost, stale, failed, n := twoInstances(t, d1, d2, "f02a")
		note(t, "with the shared lock: %d grants across 2 instances, %d errors, %d statements lost, %d revoked statements back", n, failed, lost, stale)
		if stale > 0 {
			t.Errorf("%d revoked statements were written back by the other instance although both share the Lease lock", stale)
		}
		if lost > 0 {
			t.Errorf("%d of %d successful grants lost their policy statement although both instances share the Lease lock", lost, n-failed)
		}
		if failed > 0 {
			t.Errorf("%d grants failed", failed)
		}
		if store.Len() != 0 {
			t.Errorf("%d lock Lease(s) left after the operations", store.Len())
		}
	})

	t.Run("no shared lock (write verification only)", func(t *testing.T) {
		lost, stale, failed, n := twoInstances(t, newDriver(), newDriver(), "f02b")
		note(t, "without the shared lock: %d grants across 2 instances, %d errors (Aborted is retried by the sidecar), %d statements lost, %d revoked statements back", n, failed, lost, stale)
		if lost > 0 || stale > 0 {
			note(t, "write verification alone does not prevent lost or resurrected statements: the shared Lease lock is required when two driver processes may run")
		}
	})
}

// twoInstances grants env.ManyGrants accesses in parallel through d1 and d2,
// then revokes half of them while granting more. It counts the statements of
// live accesses lost on the way, and the statements of revoked accesses
// written back by the other instance (stale: their sub-user is gone). A
// revoked sub-user that still exists is a security failure in any mode.
func twoInstances(t *testing.T, d1, d2 *driver.Driver, label string) (lost, stale, failed, n int) {
	ctx := ctxT(t)
	name, _ := mustBucket(t, d1, env.A, label, nil)
	n = env.ManyGrants
	accs, errs := grantMany(t, []*driver.Driver{d1, d2}, name, n)
	for _, err := range errs {
		if err != nil {
			failed++
		}
	}
	revoked := make([]bool, len(accs))
	var wg sync.WaitGroup
	var more []access
	var moreErrs []error
	wg.Go(func() { more, moreErrs = grantMany(t, []*driver.Driver{d2, d1}, name, n/2) })
	for i, a := range accs {
		if errs[i] == nil && i%2 == 0 {
			d := d1
			if i%4 == 0 {
				d = d2
			}
			wg.Go(func() { revoked[i] = revoke(ctx, d, name, a.AK) == nil })
		}
	}
	wg.Wait()
	sids := statementSids(t, env.A.Root, name)
	users := subUsers(t, env.A.Root)
	for i, a := range accs {
		if a.AK == "" {
			continue
		}
		has := slices.Contains(sids, policy.SidFor(a.AK))
		if revoked[i] {
			if _, ok := users[a.AK]; ok {
				t.Errorf("SECURITY: revoked sub-user %s still exists", a.AK)
			}
			if has {
				stale++
			}
		}
		if errs[i] == nil && !revoked[i] && !has {
			lost++
		}
	}
	for i, a := range more {
		switch {
		case moreErrs[i] != nil:
			failed++
		case !slices.Contains(sids, policy.SidFor(a.AK)):
			lost++
		}
	}
	return lost, stale, failed, n + len(more)
}

// F03: how many grants one bucket policy can hold.
func TestF03_PolicySizeLimit(t *testing.T) {
	check(t, "F03", "Concurrency", "Number of accesses one bucket policy can hold")
	realOnly(t, "S3DS policy size limit")
	if !env.Slow {
		t.Skip("set LAB_SLOW=1")
	}
	ctx := ctxT(t)
	d := newDriver()
	name, _ := mustBucket(t, d, env.A, "f03", nil)
	const max = 200
	for i := range max {
		a, err := grant(ctx, d, name, accountName(), config.AccessReadWrite)
		if err != nil {
			note(t, "grant %d failed: %s; policy size %d bytes", i+1, errCode(err), len(policyOf(t, env.A.Root, name)))
			if i < 50 {
				finding(t, "one bucket cannot hold more than %d accesses", i)
			}
			return
		}
		t.Cleanup(func() { dropSubUser(env.A.Root, a.AK) })
	}
	note(t, "%d accesses on one bucket, policy %d bytes", max, len(policyOf(t, env.A.Root, name)))
}

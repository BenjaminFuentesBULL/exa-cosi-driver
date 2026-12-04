//go:build lab

package lab

import (
	"slices"
	"sync"
	"testing"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/driver"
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
	check(t, "F02", "Concurrency", "Two driver instances granting on the same bucket at the same time")
	d1, d2 := newDriver(), newDriver()
	name, _ := mustBucket(t, d1, env.A, "f02", nil)
	n := env.ManyGrants
	accs, errs := grantMany(t, []*driver.Driver{d1, d2}, name, n)
	failed := 0
	for _, err := range errs {
		if err != nil {
			failed++
		}
	}
	sids := statementSids(t, env.A.Root, name)
	lost := 0
	for i, a := range accs {
		if errs[i] == nil && !slices.Contains(sids, policy.SidFor(a.AK)) {
			lost++
		}
	}
	note(t, "%d grants across 2 instances: %d errors, %d statements present", n, failed, len(sids))
	if lost > 0 {
		finding(t, "%d of %d successful grants lost their policy statement: the bucket policy is read-modify-write without a cross-process lock, so two active driver instances overwrite each other. Keep exactly one leader (the chart's Lease) and never point two driver releases at the same root user", lost, n-failed)
	}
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

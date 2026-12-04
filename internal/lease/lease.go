// Package lease provides a lock shared by several driver processes, held on a
// Kubernetes Lease.
//
// S3DS keeps one policy document per bucket and offers no conditional write,
// so a grant or revoke is a read-modify-write cycle. An in-process mutex is
// enough for one driver, but two processes (a leader hand-over with calls
// still in flight, a second replica serving by mistake) would lose each
// other's statements. The Lease makes those cycles mutually exclusive across
// processes, through the API server's optimistic concurrency.
//
// Expiry is judged with the waiter's own clock (how long the Lease has stayed
// unchanged), never by comparing timestamps written by another node, so clock
// skew between nodes does not matter.
package lease

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"sync"
	"time"

	coordv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// KeyAnnotation records, on each Lease, the key it locks.
const KeyAnnotation = "exa.cosi.ddn.com/lock-key"

// NamePrefix starts the name of every lock Lease.
const NamePrefix = "exa-cosi-lock-"

// DefaultTTL is how long a Lease stays valid without renewal. Holders renew
// it every TTL/3, so only a crashed holder lets it expire.
const DefaultTTL = 30 * time.Second

// Store is the subset of the Lease API the lock needs. Update and Delete must
// fail with a Conflict error when resourceVersion is stale.
type Store interface {
	Get(ctx context.Context, name string) (*coordv1.Lease, error)
	Create(ctx context.Context, l *coordv1.Lease) (*coordv1.Lease, error)
	Update(ctx context.Context, l *coordv1.Lease) (*coordv1.Lease, error)
	Delete(ctx context.Context, name, resourceVersion string) error
}

// Locker acquires locks on Leases.
type Locker struct {
	store    Store
	identity string
	ttl      time.Duration
	poll     time.Duration
	log      *slog.Logger
}

// New returns a Locker. identity names the process (for example the pod
// name) in the Leases it holds.
func New(store Store, identity string, log *slog.Logger) *Locker {
	return &Locker{store: store, identity: identity, ttl: DefaultTTL, poll: 200 * time.Millisecond, log: log}
}

// WithTiming changes the TTL and the polling interval (tests).
func (l *Locker) WithTiming(ttl, poll time.Duration) *Locker {
	l.ttl, l.poll = ttl, poll
	return l
}

// Name returns the Lease name used for key.
func Name(key string) string {
	sum := sha256.Sum256([]byte(key))
	return NamePrefix + hex.EncodeToString(sum[:10])
}

// Acquire blocks until it holds the lock for key, or ctx ends. It returns a
// context that is cancelled if the lock is lost (the Lease could not be
// renewed), and the function releasing the lock. The work done under the lock
// must use the returned context.
func (l *Locker) Acquire(ctx context.Context, key string) (context.Context, func(), error) {
	name := Name(key)
	holder := l.identity + "/" + randomSuffix()
	var seenRV string
	var seenAt time.Time

	for {
		cur, err := l.store.Get(ctx, name)
		switch {
		case apierrors.IsNotFound(err):
			created, err := l.store.Create(ctx, l.newLease(name, key, holder))
			if err == nil {
				return l.hold(ctx, created, holder)
			}
			if !apierrors.IsAlreadyExists(err) {
				return nil, nil, fmt.Errorf("create lock Lease %s: %w", name, err)
			}
		case err != nil:
			return nil, nil, fmt.Errorf("get lock Lease %s: %w", name, err)
		default:
			free := cur.Spec.HolderIdentity == nil || *cur.Spec.HolderIdentity == ""
			if !free {
				if cur.ResourceVersion != seenRV {
					seenRV, seenAt = cur.ResourceVersion, time.Now()
				} else if time.Since(seenAt) >= l.ttlOf(cur) {
					l.log.Warn("taking over an expired lock", "lease", name, "key", key, "previousHolder", *cur.Spec.HolderIdentity)
					free = true
				}
			}
			if free {
				next := cur.DeepCopy()
				l.claim(next, holder)
				updated, err := l.store.Update(ctx, next)
				if err == nil {
					return l.hold(ctx, updated, holder)
				}
				if !apierrors.IsConflict(err) && !apierrors.IsNotFound(err) {
					return nil, nil, fmt.Errorf("take lock Lease %s: %w", name, err)
				}
				continue // someone else moved first: look again
			}
		}

		select {
		case <-ctx.Done():
			who := "another process"
			if cur != nil && cur.Spec.HolderIdentity != nil {
				who = *cur.Spec.HolderIdentity
			}
			return nil, nil, fmt.Errorf("waiting for lock %s (Lease %s) held by %s: %w", key, name, who, ctx.Err())
		case <-time.After(l.poll/2 + mrand.N(l.poll)):
		}
	}
}

func (l *Locker) ttlOf(cur *coordv1.Lease) time.Duration {
	if s := cur.Spec.LeaseDurationSeconds; s != nil && *s > 0 {
		return time.Duration(*s) * time.Second
	}
	return l.ttl
}

func (l *Locker) newLease(name, key, holder string) *coordv1.Lease {
	le := &coordv1.Lease{ObjectMeta: metav1.ObjectMeta{
		Name:        name,
		Labels:      map[string]string{"app.kubernetes.io/managed-by": "exa-cosi-driver"},
		Annotations: map[string]string{KeyAnnotation: key},
	}}
	l.claim(le, holder)
	return le
}

func (l *Locker) claim(le *coordv1.Lease, holder string) {
	now := metav1.NewMicroTime(time.Now())
	secs := int32(max(1, l.ttl/time.Second))
	le.Spec.HolderIdentity = &holder
	le.Spec.LeaseDurationSeconds = &secs
	le.Spec.AcquireTime = &now
	le.Spec.RenewTime = &now
}

// hold renews the Lease until released, and cancels the returned context if
// the Lease is lost.
func (l *Locker) hold(ctx context.Context, le *coordv1.Lease, holder string) (context.Context, func(), error) {
	lockedCtx, cancel := context.WithCancel(ctx)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	current := le

	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(max(l.ttl/3, 10*time.Millisecond))
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-lockedCtx.Done():
				return
			case <-t.C:
			}
			mu.Lock()
			next := current.DeepCopy()
			now := metav1.NewMicroTime(time.Now())
			next.Spec.RenewTime = &now
			updated, err := l.store.Update(lockedCtx, next)
			if err == nil {
				current = updated
			}
			mu.Unlock()
			if err != nil && lockedCtx.Err() == nil {
				l.log.Error("lock lost: cancelling the operation it protects", "lease", le.Name, "holder", holder, "error", err)
				cancel()
				return
			}
		}
	}()

	var once sync.Once
	release := func() {
		once.Do(func() {
			close(stop)
			wg.Wait()
			lost := lockedCtx.Err() != nil && ctx.Err() == nil
			cancel()
			if lost {
				return // somebody else may hold it now
			}
			mu.Lock()
			name, rv := current.Name, current.ResourceVersion
			mu.Unlock()
			dctx, dcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer dcancel()
			if err := l.store.Delete(dctx, name, rv); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
				// It expires on its own after the TTL.
				l.log.Warn("could not release lock Lease", "lease", name, "error", err)
			}
		})
	}
	return lockedCtx, release, nil
}

func randomSuffix() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

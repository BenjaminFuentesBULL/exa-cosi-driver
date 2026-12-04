package lease

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestMutualExclusionAcrossLockers(t *testing.T) {
	store := NewMemoryStore()
	lockers := []*Locker{
		New(store, "pod-a", quiet()).WithTiming(time.Second, 5*time.Millisecond),
		New(store, "pod-b", quiet()).WithTiming(time.Second, 5*time.Millisecond),
	}
	var inside, maxInside, done atomic.Int32
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			lctx, release, err := lockers[i%2].Acquire(ctx, "s3|bucket-1")
			if err != nil {
				t.Error(err)
				return
			}
			n := inside.Add(1)
			for {
				m := maxInside.Load()
				if n <= m || maxInside.CompareAndSwap(m, n) {
					break
				}
			}
			time.Sleep(2 * time.Millisecond)
			if lctx.Err() != nil {
				t.Error("lock context cancelled while held")
			}
			inside.Add(-1)
			release()
			done.Add(1)
		}()
	}
	wg.Wait()
	if maxInside.Load() != 1 || done.Load() != 20 {
		t.Fatalf("max holders at once = %d, completed = %d", maxInside.Load(), done.Load())
	}
	if store.Len() != 0 {
		t.Fatalf("%d Lease(s) left after release", store.Len())
	}
}

func TestDifferentKeysDoNotBlock(t *testing.T) {
	store := NewMemoryStore()
	l := New(store, "pod-a", quiet())
	ctx := context.Background()
	_, r1, err := l.Acquire(ctx, "s3|bucket-1")
	if err != nil {
		t.Fatal(err)
	}
	defer r1()
	tctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	_, r2, err := l.Acquire(tctx, "s3|bucket-2")
	if err != nil {
		t.Fatalf("another key blocked: %v", err)
	}
	r2()
}

func TestWaitTimesOutWhileHeld(t *testing.T) {
	store := NewMemoryStore()
	a := New(store, "pod-a", quiet()).WithTiming(time.Minute, 5*time.Millisecond)
	b := New(store, "pod-b", quiet()).WithTiming(time.Minute, 5*time.Millisecond)
	_, release, err := a.Acquire(context.Background(), "k")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, _, err := b.Acquire(ctx, "k"); err == nil {
		t.Fatalf("acquired a lock held by another process")
	}
}

func TestExpiredLockIsTakenOver(t *testing.T) {
	store := NewMemoryStore()
	crashed := New(store, "pod-a", quiet()).WithTiming(time.Second, 5*time.Millisecond)
	// Acquire, then stop renewing without releasing: simulate a crash by
	// cancelling the renewal context's parent and never calling release.
	ctx, cancel := context.WithCancel(context.Background())
	if _, _, err := crashed.Acquire(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	cancel() // renewals stop; the Lease stays with its holder

	b := New(store, "pod-b", quiet()).WithTiming(time.Second, 20*time.Millisecond)
	start := time.Now()
	wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wcancel()
	_, release, err := b.Acquire(wctx, "k")
	if err != nil {
		t.Fatalf("expired lock not taken over: %v", err)
	}
	release()
	if took := time.Since(start); took < 900*time.Millisecond {
		t.Fatalf("took over after %s, before the TTL", took)
	}
}

func TestRenewalKeepsLockPastTTL(t *testing.T) {
	store := NewMemoryStore()
	a := New(store, "pod-a", quiet()).WithTiming(300*time.Millisecond, 5*time.Millisecond)
	b := New(store, "pod-b", quiet()).WithTiming(300*time.Millisecond, 5*time.Millisecond)
	lctx, release, err := a.Acquire(context.Background(), "k")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second) // > 3 TTLs
	defer cancel()
	if _, _, err := b.Acquire(ctx, "k"); err == nil {
		t.Fatalf("lock taken over although its holder kept renewing it")
	}
	if lctx.Err() != nil {
		t.Fatalf("holder lost its lock: %v", lctx.Err())
	}
	release()
}

func TestLostLockCancelsContext(t *testing.T) {
	store := NewMemoryStore()
	a := New(store, "pod-a", quiet()).WithTiming(150*time.Millisecond, 5*time.Millisecond)
	lctx, release, err := a.Acquire(context.Background(), "k")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// Someone deletes the Lease (or takes it over): the next renewal fails.
	l, _ := store.Get(context.Background(), Name("k"))
	if err := store.Delete(context.Background(), l.Name, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-lctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatalf("operation context not cancelled after the lock was lost")
	}
}

func TestNameIsStableAndDNSSafe(t *testing.T) {
	n := Name("https://s3.example:443|bucket-1")
	if n != Name("https://s3.example:443|bucket-1") || len(n) > 63 || n == Name("https://s3.example:443|bucket-2") {
		t.Fatalf("Name = %q", n)
	}
}

package keylock

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestSameKeyIsSerialized(t *testing.T) {
	l := New()
	var inside, maxInside atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := l.Lock("k")
			n := inside.Add(1)
			for {
				m := maxInside.Load()
				if n <= m || maxInside.CompareAndSwap(m, n) {
					break
				}
			}
			inside.Add(-1)
			unlock()
		}()
	}
	wg.Wait()
	if maxInside.Load() != 1 {
		t.Fatalf("%d goroutines held the same key at once", maxInside.Load())
	}
	if len(l.locks) != 0 {
		t.Fatalf("%d keys leaked", len(l.locks))
	}
}

func TestDifferentKeysDoNotBlock(t *testing.T) {
	l := New()
	unlockA := l.Lock("a")
	unlockB := l.Lock("b") // would deadlock if keys shared a mutex
	unlockB()
	unlockA()
}

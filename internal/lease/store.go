package lease

import (
	"context"
	"strconv"
	"sync"

	coordv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	coordclient "k8s.io/client-go/kubernetes/typed/coordination/v1"
)

// KubeStore stores Leases in one namespace of the Kubernetes API.
func KubeStore(c coordclient.LeaseInterface) Store { return kubeStore{c} }

type kubeStore struct{ c coordclient.LeaseInterface }

func (s kubeStore) Get(ctx context.Context, name string) (*coordv1.Lease, error) {
	return s.c.Get(ctx, name, metav1.GetOptions{})
}

func (s kubeStore) Create(ctx context.Context, l *coordv1.Lease) (*coordv1.Lease, error) {
	return s.c.Create(ctx, l, metav1.CreateOptions{})
}

func (s kubeStore) Update(ctx context.Context, l *coordv1.Lease) (*coordv1.Lease, error) {
	return s.c.Update(ctx, l, metav1.UpdateOptions{})
}

func (s kubeStore) Delete(ctx context.Context, name, resourceVersion string) error {
	opts := metav1.DeleteOptions{}
	if resourceVersion != "" {
		opts.Preconditions = &metav1.Preconditions{ResourceVersion: &resourceVersion}
	}
	return s.c.Delete(ctx, name, opts)
}

// MemoryStore is an in-memory Store with the API server's optimistic
// concurrency (the client-go fake clientset does not check resourceVersion).
// It lets tests share locks between several drivers in one process.
type MemoryStore struct {
	mu     sync.Mutex
	rv     int
	leases map[string]*coordv1.Lease
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore { return &MemoryStore{leases: map[string]*coordv1.Lease{}} }

var leaseGR = schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}

// Get implements Store.
func (m *MemoryStore) Get(_ context.Context, name string) (*coordv1.Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[name]
	if !ok {
		return nil, apierrors.NewNotFound(leaseGR, name)
	}
	return l.DeepCopy(), nil
}

// Create implements Store.
func (m *MemoryStore) Create(_ context.Context, l *coordv1.Lease) (*coordv1.Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.leases[l.Name]; ok {
		return nil, apierrors.NewAlreadyExists(leaseGR, l.Name)
	}
	return m.put(l), nil
}

// Update implements Store.
func (m *MemoryStore) Update(_ context.Context, l *coordv1.Lease) (*coordv1.Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.leases[l.Name]
	if !ok {
		return nil, apierrors.NewNotFound(leaseGR, l.Name)
	}
	if l.ResourceVersion != cur.ResourceVersion {
		return nil, apierrors.NewConflict(leaseGR, l.Name, nil)
	}
	return m.put(l), nil
}

// Delete implements Store.
func (m *MemoryStore) Delete(_ context.Context, name, resourceVersion string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.leases[name]
	if !ok {
		return apierrors.NewNotFound(leaseGR, name)
	}
	if resourceVersion != "" && resourceVersion != cur.ResourceVersion {
		return apierrors.NewConflict(leaseGR, name, nil)
	}
	delete(m.leases, name)
	return nil
}

// Len returns the number of Leases (tests).
func (m *MemoryStore) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.leases)
}

func (m *MemoryStore) put(l *coordv1.Lease) *coordv1.Lease {
	m.rv++
	c := l.DeepCopy()
	c.ResourceVersion = strconv.Itoa(m.rv)
	m.leases[c.Name] = c
	return c.DeepCopy()
}

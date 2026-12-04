// Package kube reads the Kubernetes objects the driver depends on: the root
// user and CA Secrets named by BucketClass parameters, and COSI Bucket objects.
package kube

import (
	"context"
	"errors"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// BucketGVR is the cluster-scoped COSI v1alpha1 Bucket resource.
var BucketGVR = schema.GroupVersionResource{Group: "objectstorage.k8s.io", Version: "v1alpha1", Resource: "buckets"}

// BucketClassGVR is the cluster-scoped COSI v1alpha1 BucketClass resource.
var BucketClassGVR = schema.GroupVersionResource{Group: "objectstorage.k8s.io", Version: "v1alpha1", Resource: "bucketclasses"}

// ErrNotFound is returned when a Secret or Bucket does not exist.
var ErrNotFound = errors.New("not found")

// Reader is what the driver needs from the Kubernetes API.
type Reader interface {
	// Secret returns the data of a Secret.
	Secret(ctx context.Context, namespace, name string) (map[string][]byte, error)
	// BucketParameters returns spec.parameters of the COSI Bucket handled by
	// driverName whose status.bucketID is bucketID.
	BucketParameters(ctx context.Context, driverName, bucketID string) (map[string]string, error)
	// ClassParameters returns the parameters of every BucketClass handled by
	// driverName.
	ClassParameters(ctx context.Context, driverName string) ([]map[string]string, error)
}

// Client implements Reader with client-go.
type Client struct {
	core    kubernetes.Interface
	dynamic dynamic.Interface
}

// New returns a Reader backed by the given clients.
func New(core kubernetes.Interface, dyn dynamic.Interface) *Client {
	return &Client{core: core, dynamic: dyn}
}

// Secret implements Reader.
func (c *Client) Secret(ctx context.Context, namespace, name string) (map[string][]byte, error) {
	s, err := c.core.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("secret %s/%s: %w", namespace, name, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("get secret %s/%s: %w", namespace, name, err)
	}
	return s.Data, nil
}

// BucketParameters implements Reader. The driver returns the Bucket object
// name as bucket_id, so a direct Get usually succeeds; a List fallback covers
// Buckets whose ID differs from their name.
func (c *Client) BucketParameters(ctx context.Context, driverName, bucketID string) (map[string]string, error) {
	res := c.dynamic.Resource(BucketGVR)
	obj, err := res.Get(ctx, bucketID, metav1.GetOptions{})
	switch {
	case err == nil:
		if p, ok := matchBucket(obj, driverName, bucketID); ok {
			return p, nil
		}
	case !apierrors.IsNotFound(err):
		return nil, fmt.Errorf("get Bucket %s: %w", bucketID, err)
	}

	list, err := res.List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list Buckets: %w", err)
	}
	for i := range list.Items {
		if p, ok := matchBucket(&list.Items[i], driverName, bucketID); ok {
			return p, nil
		}
	}
	return nil, fmt.Errorf("COSI Bucket with bucketID %q for driver %s: %w", bucketID, driverName, ErrNotFound)
}

// ClassParameters implements Reader.
func (c *Client) ClassParameters(ctx context.Context, driverName string) ([]map[string]string, error) {
	list, err := c.dynamic.Resource(BucketClassGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list BucketClasses: %w", err)
	}
	var out []map[string]string
	for i := range list.Items {
		obj := list.Items[i].Object
		if driver, _, _ := unstructured.NestedString(obj, "driverName"); driver != driverName {
			continue
		}
		params, _, _ := unstructured.NestedStringMap(obj, "parameters")
		if params == nil {
			params = map[string]string{}
		}
		out = append(out, params)
	}
	return out, nil
}

func matchBucket(obj *unstructured.Unstructured, driverName, bucketID string) (map[string]string, bool) {
	driver, _, _ := unstructured.NestedString(obj.Object, "spec", "driverName")
	if driver != driverName {
		return nil, false
	}
	id, _, _ := unstructured.NestedString(obj.Object, "status", "bucketID")
	if id != bucketID && !(id == "" && obj.GetName() == bucketID) {
		return nil, false
	}
	params, _, _ := unstructured.NestedStringMap(obj.Object, "spec", "parameters")
	if params == nil {
		params = map[string]string{}
	}
	return params, true
}

package kube

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	corefake "k8s.io/client-go/kubernetes/fake"
)

func bucket(name, driver, bucketID string, params map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "objectstorage.k8s.io/v1alpha1",
		"kind":       "Bucket",
		"metadata":   map[string]any{"name": name},
		"spec":       map[string]any{"driverName": driver, "parameters": params},
	}}
	if bucketID != "" {
		u.Object["status"] = map[string]any{"bucketID": bucketID}
	}
	return u
}

func newClient(objs ...runtime.Object) *Client {
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{BucketGVR: "BucketList"}, objs...)
	core := corefake.NewClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "s3ds", Name: "root"},
		Data:       map[string][]byte{"accessKey": []byte("AK")},
	})
	return New(core, dyn)
}

func TestBucketParameters(t *testing.T) {
	c := newClient(
		bucket("bucket-a", "exa.cosi.ddn.com", "bucket-a", map[string]any{"region": "acme"}),
		bucket("bucket-b", "other.driver", "bucket-b", map[string]any{"region": "x"}),
		bucket("static", "exa.cosi.ddn.com", "legacy-name", map[string]any{"region": "old"}),
		bucket("pending", "exa.cosi.ddn.com", "", map[string]any{"region": "new"}),
	)
	ctx := context.Background()

	cases := map[string]string{"bucket-a": "acme", "legacy-name": "old", "pending": "new"}
	for id, wantRegion := range cases {
		p, err := c.BucketParameters(ctx, "exa.cosi.ddn.com", id)
		if err != nil || p["region"] != wantRegion {
			t.Errorf("%s: params = %v, err = %v", id, p, err)
		}
	}
	if _, err := c.BucketParameters(ctx, "exa.cosi.ddn.com", "bucket-b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("bucket of another driver: err = %v", err)
	}
	if _, err := c.BucketParameters(ctx, "exa.cosi.ddn.com", "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing bucket: err = %v", err)
	}
}

func TestSecret(t *testing.T) {
	c := newClient()
	data, err := c.Secret(context.Background(), "s3ds", "root")
	if err != nil || string(data["accessKey"]) != "AK" {
		t.Fatalf("Secret = %v, %v", data, err)
	}
	if _, err := c.Secret(context.Background(), "s3ds", "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing secret: err = %v", err)
	}
}

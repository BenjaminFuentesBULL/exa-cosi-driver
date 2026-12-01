package mgmt

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestErrorsAreRedactedAndTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad","secretkey":"TOPSECRET+/x","detail":"` + strings.Repeat("a", 2000) + `"}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "AK", "SK", srv.Client())
	_, err := c.List(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if strings.Contains(msg, "TOPSECRET") {
		t.Fatalf("secret leaked: %s", msg)
	}
	if len(msg) > 700 {
		t.Fatalf("error not truncated (%d chars)", len(msg))
	}
}

func TestRequestShape(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ak, sk, _ := r.BasicAuth()
		got = append(got, r.Method+" "+r.URL.RequestURI()+" "+ak+":"+sk)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := New(srv.URL+"/", "AK", "SK", srv.Client())
	ctx := context.Background()
	_ = c.SetEnabled(ctx, "AKSUB", false)
	_ = c.Delete(ctx, "AKSUB")
	_ = c.SetBucketQuota(ctx, "b1", "10G", 5)
	_ = c.ClearBucketQuota(ctx, "b1")
	want := []string{
		"PUT /mgmt/accesskeys/AKSUB?type=accesskey AK:SK",
		"DELETE /mgmt/accesskeys/AKSUB?type=accesskey AK:SK",
		"PUT /mgmt/bucket/quota/AK/b1 AK:SK",
		"DELETE /mgmt/bucket/quota/AK/b1 AK:SK",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestUserTypeNormalization(t *testing.T) {
	k := AccessKey{UserType: "SUB USER", RootUUID: "r", UUID: "u"}
	if !k.IsSubUserOf("r") || k.IsSubUserOf("other") {
		t.Fatal("IsSubUserOf")
	}
	if (AccessKey{UserType: "ROOT_USER", RootUUID: "r", UUID: "r"}).IsSubUserOf("r") {
		t.Fatal("root user treated as sub-user")
	}
}

package driver

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"
)

// TestServesOverUnixSocket checks the services register and answer over the
// same transport the sidecar uses.
func TestServesOverUnixSocket(t *testing.T) {
	e := newEnv(t)
	sock := filepath.Join(t.TempDir(), "cosi.sock")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	cosi.RegisterIdentityServer(srv, e.driver)
	cosi.RegisterProvisionerServer(srv, e.driver)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx := context.Background()

	info, err := cosi.NewIdentityClient(conn).DriverGetInfo(ctx, &cosi.DriverGetInfoRequest{})
	if err != nil || info.Name != Name {
		t.Fatalf("DriverGetInfo = %v, %v", info, err)
	}
	prov := cosi.NewProvisionerClient(conn)
	resp, err := prov.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bucket-grpc", Parameters: e.params})
	if err != nil || resp.BucketId != "bucket-grpc" {
		t.Fatalf("DriverCreateBucket = %v, %v", resp, err)
	}
}

// Command exa-cosi-driver serves the COSI Identity and Provisioner gRPC
// services for EXAScaler S3 Data Services on a Unix socket shared with the
// upstream objectstorage-provisioner sidecar.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/DDNStorage/exa-cosi-driver/internal/driver"
	"github.com/DDNStorage/exa-cosi-driver/internal/kube"
	"github.com/DDNStorage/exa-cosi-driver/internal/lease"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	var (
		endpoint   = flag.String("endpoint", envOr("COSI_ENDPOINT", "unix:///var/lib/cosi/cosi.sock"), "COSI gRPC endpoint (unix://path)")
		logLevel   = flag.String("log-level", envOr("LOG_LEVEL", "info"), "log level: debug, info, warn, error")
		kubeconfig = flag.String("kubeconfig", os.Getenv("KUBECONFIG"), "path to a kubeconfig; in-cluster config when empty")
		rpcTimeout = flag.Duration("rpc-timeout", 2*time.Minute, "maximum duration of one COSI call")
		lockNS     = flag.String("lock-namespace", os.Getenv("POD_NAMESPACE"), "namespace of the Leases that serialize bucket changes across driver processes (empty: in-process lock only)")
		showVer    = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()
	if *showVer {
		fmt.Println(version)
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: parseLevel(*logLevel)}))
	if err := run(log, *endpoint, *kubeconfig, *lockNS, *rpcTimeout); err != nil {
		log.Error("driver stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, endpoint, kubeconfig, lockNS string, rpcTimeout time.Duration) error {
	sock, ok := strings.CutPrefix(endpoint, "unix://")
	if !ok || sock == "" {
		return fmt.Errorf("unsupported endpoint %q: expected unix:///path", endpoint)
	}

	cfg, err := restConfig(kubeconfig)
	if err != nil {
		return fmt.Errorf("kubernetes config: %w", err)
	}
	cfg.UserAgent = "exa-cosi-driver/" + version
	core, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(sock), 0o750); err != nil {
		return err
	}
	if err := os.Remove(sock); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale socket: %w", err)
	}
	lis, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	// The sidecar connects from another container; both run with the same
	// UID/GID (see the Helm chart), never "other".
	if err := os.Chmod(sock, 0o660); err != nil {
		return fmt.Errorf("chmod socket: %w", err)
	}

	srv := grpc.NewServer(grpc.UnaryInterceptor(interceptor(log, rpcTimeout)))
	var opts []driver.Option
	if lockNS != "" {
		identity := os.Getenv("POD_NAME")
		if identity == "" {
			identity, _ = os.Hostname()
		}
		locker := lease.New(lease.KubeStore(core.CoordinationV1().Leases(lockNS)), identity, log)
		opts = append(opts, driver.WithSharedLocker(locker))
		log.Info("bucket changes are serialized across driver processes", "leaseNamespace", lockNS, "identity", identity)
	} else {
		log.Warn("no lock namespace (--lock-namespace or POD_NAMESPACE): bucket changes are only serialized within this process")
	}
	d := driver.New(kube.New(core, dyn), log, opts...)
	cosi.RegisterIdentityServer(srv, d)
	cosi.RegisterProvisionerServer(srv, d)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		log.Info("shutting down")
		srv.GracefulStop()
	}()

	log.Info("serving", "driver", driver.Name, "version", version, "endpoint", endpoint)
	return srv.Serve(lis)
}

// interceptor bounds each call, logs failures and turns panics into errors so
// one bad request cannot take the driver down.
func interceptor(log *slog.Logger, timeout time.Duration) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		start := time.Now()
		defer func() {
			if r := recover(); r != nil {
				log.Error("panic in handler", "method", info.FullMethod, "panic", r, "stack", string(debug.Stack()))
				err = status.Errorf(codes.Internal, "internal error in %s", info.FullMethod)
			}
			log.Debug("rpc", "method", info.FullMethod, "duration", time.Since(start).String(), "code", status.Code(err).String())
		}()
		return handler(ctx, req)
	}
}

func restConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	return rest.InClusterConfig()
}

func parseLevel(s string) slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return slog.LevelInfo
	}
	return l
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

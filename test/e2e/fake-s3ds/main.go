// Command fake-s3ds serves the in-memory S3DS (internal/s3ds/fake) over HTTP,
// for end-to-end tests of the COSI driver in a cluster. It is NOT S3DS: it
// only mimics the calls the driver and the e2e workload make.
//
// One root user is seeded from FAKE_ROOT_ACCESS_KEY / FAKE_ROOT_SECRET_KEY.
package main

import (
	"flag"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/fake"
)

func main() {
	listen := flag.String("listen", ":9000", "listen address (S3 and management API)")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	ak, sk := os.Getenv("FAKE_ROOT_ACCESS_KEY"), os.Getenv("FAKE_ROOT_SECRET_KEY")
	if ak == "" || sk == "" {
		log.Error("FAKE_ROOT_ACCESS_KEY and FAKE_ROOT_SECRET_KEY are required")
		os.Exit(2)
	}
	srv := fake.NewServer()
	root := srv.AddRootUserWithKeys(envOr("FAKE_ROOT_TAG", "tenant-a"), ak, sk)
	log.Info("seeded root user", "tag", root.Tag, "accessKey", root.AccessKey, "uuid", root.UUID)

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		srv.ServeHTTP(rec, r)
		log.Info("request", "method", r.Method, "uri", r.URL.RequestURI(), "status", rec.status, "duration", time.Since(start).String())
	})
	log.Info("listening", "addr", *listen)
	if err := http.ListenAndServe(*listen, h); err != nil { //nolint:gosec // test server
		log.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

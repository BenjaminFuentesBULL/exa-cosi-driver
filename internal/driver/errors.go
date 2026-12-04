package driver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/DDNStorage/exa-cosi-driver/internal/config"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/mgmt"
	"github.com/DDNStorage/exa-cosi-driver/internal/s3ds/s3api"
)

// Note on codes.AlreadyExists: the v0.2.2 sidecar treats it as success and then
// dereferences the (nil) response. On DriverGrantBucketAccess that panics the
// sidecar, so grant conflicts are reported as FailedPrecondition. On
// DriverCreateBucket the sidecar turns a nil response into a retryable error,
// so AlreadyExists is safe there and is used for name conflicts.

func failedPrecondition(format string, args ...any) error {
	return status.Errorf(codes.FailedPrecondition, format, args...)
}

// aborted reports a concurrency conflict; the sidecar retries the call.
func aborted(format string, args ...any) error {
	return status.Errorf(codes.Aborted, format, args...)
}

func invalidArgument(format string, args ...any) error {
	return status.Errorf(codes.InvalidArgument, format, args...)
}

// toStatus converts any error into a gRPC status error.
func toStatus(op string, err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	msg := fmt.Sprintf("%s: %v", op, err)

	var cfgErr *config.Error
	if errors.As(err, &cfgErr) {
		return status.Error(codes.InvalidArgument, msg)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, msg)
	}
	if errors.Is(err, context.Canceled) {
		return status.Error(codes.Canceled, msg)
	}

	var mgmtErr *mgmt.APIError
	if errors.As(err, &mgmtErr) {
		return status.Error(codeForHTTP(mgmtErr.Status), msg)
	}

	if code := s3api.Code(err); code != "" {
		switch code {
		case "AccessDenied", "InvalidAccessKeyId", "SignatureDoesNotMatch":
			return status.Error(codes.PermissionDenied, msg)
		case "InvalidBucketName":
			return status.Error(codes.InvalidArgument, msg)
		case "BucketNotEmpty":
			return status.Error(codes.FailedPrecondition, msg)
		}
		if s := s3api.HTTPStatus(err); s != 0 {
			return status.Error(codeForHTTP(s), msg)
		}
		return status.Error(codes.Internal, msg)
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		return status.Error(codes.Unavailable, msg)
	}
	return status.Error(codes.Internal, msg)
}

func codeForHTTP(s int) codes.Code {
	switch {
	case s == http.StatusUnauthorized || s == http.StatusForbidden:
		return codes.PermissionDenied
	// Never NotFound: the sidecar treats NotFound from DriverDeleteBucket as
	// "already deleted" and would drop the Bucket while data remains. Real
	// "already gone" cases are handled explicitly and return OK.
	case s == http.StatusNotFound || s == http.StatusConflict || s == http.StatusBadRequest:
		return codes.FailedPrecondition
	case s == http.StatusTooManyRequests || s >= 500:
		return codes.Unavailable
	default:
		return codes.Internal
	}
}

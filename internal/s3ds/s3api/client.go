// Package s3api wraps the S3 calls the driver makes against S3DS.
//
// It deliberately exposes only the operations the driver needs, all of them
// documented as supported by S3DS. Do not add calls to S3 sub-resources that
// S3DS does not document: behaviour for those is not guaranteed.
package s3api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// HeaderSpecifiedDirectory makes S3DS create the bucket directory under the
// given EXAScaler path.
const HeaderSpecifiedDirectory = "x-ddn-specified-directory"

// Client is an S3 client for one S3DS endpoint and one set of credentials.
type Client struct {
	s3 *s3.Client
}

// Options configure New.
type Options struct {
	Endpoint   string
	Region     string
	AccessKey  string
	SecretKey  string
	HTTPClient *http.Client
}

// New builds a path-style SigV4 client. Checksums are only sent when an
// operation requires them: S3DS supports the usual algorithms, but recent SDK
// defaults add trailers that S3-compatible servers commonly reject.
func New(o Options) *Client {
	cfg := aws.Config{
		Region:                     o.Region,
		Credentials:                credentials.NewStaticCredentialsProvider(o.AccessKey, o.SecretKey, ""),
		HTTPClient:                 o.HTTPClient,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		RetryMaxAttempts:           3,
	}
	return &Client{s3: s3.NewFromConfig(cfg, func(so *s3.Options) {
		so.BaseEndpoint = aws.String(o.Endpoint)
		so.UsePathStyle = true
	})}
}

// CreateBucket creates a bucket, optionally under an EXAScaler directory.
func (c *Client) CreateBucket(ctx context.Context, bucket, directory string) error {
	var opts []func(*s3.Options)
	if directory != "" {
		opts = append(opts, s3.WithAPIOptions(smithyhttp.AddHeaderValue(HeaderSpecifiedDirectory, directory)))
	}
	_, err := c.s3.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}, opts...)
	return err
}

// BucketOwner returns the canonical ID (the S3DS user UUID) of the bucket
// owner. It only succeeds for callers allowed to read the bucket ACL.
func (c *Client) BucketOwner(ctx context.Context, bucket string) (string, error) {
	out, err := c.s3.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: aws.String(bucket)})
	if err != nil {
		return "", err
	}
	if out.Owner == nil || out.Owner.ID == nil {
		return "", errors.New("bucket ACL has no owner")
	}
	return *out.Owner.ID, nil
}

// HeadBucket checks that the bucket exists and is accessible.
func (c *Client) HeadBucket(ctx context.Context, bucket string) error {
	_, err := c.s3.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bucket)})
	return err
}

// PutOwnershipControls sets the bucket object-ownership rule.
func (c *Client) PutOwnershipControls(ctx context.Context, bucket, ownership string) error {
	_, err := c.s3.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{
		Bucket: aws.String(bucket),
		OwnershipControls: &types.OwnershipControls{Rules: []types.OwnershipControlsRule{
			{ObjectOwnership: types.ObjectOwnership(ownership)},
		}},
	})
	return err
}

// EnableVersioning turns on bucket versioning.
func (c *Client) EnableVersioning(ctx context.Context, bucket string) error {
	_, err := c.s3.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(bucket),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
	})
	return err
}

// GetPolicy returns the bucket policy, or nil if the bucket has none.
func (c *Client) GetPolicy(ctx context.Context, bucket string) ([]byte, error) {
	out, err := c.s3.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: aws.String(bucket)})
	if err != nil {
		if HasCode(err, "NoSuchBucketPolicy") {
			return nil, nil
		}
		return nil, err
	}
	if out.Policy == nil {
		return nil, nil
	}
	return []byte(*out.Policy), nil
}

// PutPolicy replaces the bucket policy.
func (c *Client) PutPolicy(ctx context.Context, bucket string, doc []byte) error {
	_, err := c.s3.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{
		Bucket: aws.String(bucket),
		Policy: aws.String(string(doc)),
	})
	return err
}

// DeletePolicy removes the bucket policy. S3DS succeeds when there is none.
func (c *Client) DeletePolicy(ctx context.Context, bucket string) error {
	_, err := c.s3.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: aws.String(bucket)})
	if HasCode(err, "NoSuchBucketPolicy") {
		return nil
	}
	return err
}

// IsEmpty reports whether the bucket holds no object, no object version and
// no delete marker.
func (c *Client) IsEmpty(ctx context.Context, bucket string) (bool, error) {
	objs, err := c.s3.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(bucket), MaxKeys: aws.Int32(1)})
	if err != nil {
		return false, err
	}
	if len(objs.Contents) > 0 {
		return false, nil
	}
	vers, err := c.s3.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket), MaxKeys: aws.Int32(1)})
	if err != nil {
		return false, err
	}
	return len(vers.Versions) == 0 && len(vers.DeleteMarkers) == 0, nil
}

// DeleteBucket deletes an empty bucket.
func (c *Client) DeleteBucket(ctx context.Context, bucket string) error {
	_, err := c.s3.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(bucket)})
	return err
}

// Code returns the S3 error code of err, or "" if err is not an S3 API error.
func Code(err error) string {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode()
	}
	return ""
}

// HasCode reports whether err carries one of the given S3 error codes.
func HasCode(err error, codes ...string) bool {
	if err == nil {
		return false
	}
	c := Code(err)
	for _, want := range codes {
		if strings.EqualFold(c, want) {
			return true
		}
	}
	return false
}

// IsInvalidPrincipal reports whether S3DS refused a bucket policy because a
// principal names no existing user ("MalformedPolicy: Invalid principal in
// policy"), typically a user deleted after its statement was written.
func IsInvalidPrincipal(err error) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && strings.EqualFold(apiErr.ErrorCode(), "MalformedPolicy") &&
		strings.Contains(strings.ToLower(apiErr.ErrorMessage()), "principal")
}

// IsNoSuchBucket reports whether err means the bucket does not exist.
// HeadBucket returns a bare 404 ("NotFound"), other calls "NoSuchBucket".
func IsNoSuchBucket(err error) bool {
	return HasCode(err, "NoSuchBucket", "NotFound")
}

// HTTPStatus returns the HTTP status code carried by err, or 0.
func HTTPStatus(err error) int {
	var respErr *smithyhttp.ResponseError
	if errors.As(err, &respErr) {
		return respErr.HTTPStatusCode()
	}
	return 0
}

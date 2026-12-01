// Package mgmt is a client for the S3DS management REST API (port 8088),
// authenticated as a root user (HTTP Basic, accesskey:secretkey).
//
// Only the calls the driver needs are implemented: listing, creating,
// enabling/disabling and deleting the root user's sub-users, and bucket
// quotas. See the S3DS 6.3.9 Installation and Administration Guide, sections
// 2.5.3 and 3.4.2.
package mgmt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// User types reported by S3DS. The guide spells the sub-user type both
// "SUB_USER" and "SUB USER"; NormalizeUserType folds both.
const (
	UserTypeRoot = "ROOT_USER"
	UserTypeSub  = "SUB_USER"
)

// AccessKey is an S3DS user as returned by /mgmt/accesskeys.
type AccessKey struct {
	AccessKey string `json:"accesskey"`
	SecretKey string `json:"secretkey"`
	Tag       string `json:"tag"`
	UUID      string `json:"uuid"`
	RootUUID  string `json:"root_uuid"`
	UserType  string `json:"user_type"`
	Enabled   bool   `json:"enabled"`
}

// IsSubUserOf reports whether k is a sub-user of the root user rootUUID.
func (k AccessKey) IsSubUserOf(rootUUID string) bool {
	return NormalizeUserType(k.UserType) == UserTypeSub && k.RootUUID == rootUUID && k.UUID != rootUUID
}

// NormalizeUserType upper-cases and replaces spaces with underscores.
func NormalizeUserType(t string) string {
	return strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(t)), " ", "_")
}

// APIError is a non-2xx response from the management API.
type APIError struct {
	Method string
	Path   string
	Status int
	Body   string // truncated, secrets redacted
}

func (e *APIError) Error() string {
	return fmt.Sprintf("s3ds mgmt %s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Body)
}

// IsNotFound reports whether err is an HTTP 404 from the management API.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}

// Client talks to one S3DS management endpoint as one root user.
type Client struct {
	endpoint  string
	accessKey string
	secretKey string
	http      *http.Client
}

// New returns a client. endpoint is e.g. "https://s3ds-node:8088".
func New(endpoint, accessKey, secretKey string, httpClient *http.Client) *Client {
	return &Client{
		endpoint:  strings.TrimRight(endpoint, "/"),
		accessKey: accessKey,
		secretKey: secretKey,
		http:      httpClient,
	}
}

// List returns the root user's own entry and all its sub-users.
func (c *Client) List(ctx context.Context) ([]AccessKey, error) {
	var out []AccessKey
	if err := c.do(ctx, http.MethodGet, "/mgmt/accesskeys", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Self returns the authenticated root user's entry.
func (c *Client) Self(ctx context.Context) (AccessKey, error) {
	keys, err := c.List(ctx)
	if err != nil {
		return AccessKey{}, err
	}
	for _, k := range keys {
		if k.AccessKey == c.accessKey {
			return k, nil
		}
	}
	return AccessKey{}, fmt.Errorf("s3ds mgmt: accesskey %s not found in its own listing", c.accessKey)
}

// CreateSubUser creates a sub-user of the authenticated root user.
func (c *Client) CreateSubUser(ctx context.Context, tag string) (AccessKey, error) {
	var out AccessKey
	err := c.do(ctx, http.MethodPost, "/mgmt/accesskeys", nil, map[string]any{"tag": tag}, &out)
	return out, err
}

// SetEnabled enables or disables a sub-user identified by its accesskey.
func (c *Client) SetEnabled(ctx context.Context, accessKey string, enabled bool) error {
	q := url.Values{"type": {"accesskey"}}
	return c.do(ctx, http.MethodPut, "/mgmt/accesskeys/"+url.PathEscape(accessKey), q, map[string]any{"enabled": enabled}, nil)
}

// Delete deletes a sub-user identified by its accesskey. S3DS requires the
// user to be disabled first.
func (c *Client) Delete(ctx context.Context, accessKey string) error {
	q := url.Values{"type": {"accesskey"}}
	return c.do(ctx, http.MethodDelete, "/mgmt/accesskeys/"+url.PathEscape(accessKey), q, nil, nil)
}

// SetBucketQuota sets the hard block and inode limits of a bucket owned by the
// authenticated root user. blockHard uses the S3DS syntax ("10G", "500M").
func (c *Client) SetBucketQuota(ctx context.Context, bucket, blockHard string, inodeHard int64) error {
	body := map[string]any{"block_hard": blockHard, "inode_hard": inodeHard}
	return c.do(ctx, http.MethodPut, c.quotaPath(bucket), nil, body, nil)
}

// ClearBucketQuota removes the quota of a bucket.
func (c *Client) ClearBucketQuota(ctx context.Context, bucket string) error {
	return c.do(ctx, http.MethodDelete, c.quotaPath(bucket), nil, nil, nil)
}

func (c *Client) quotaPath(bucket string) string {
	return "/mgmt/bucket/quota/" + url.PathEscape(c.accessKey) + "/" + url.PathEscape(bucket)
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, in, out any) error {
	u := c.endpoint + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.accessKey, c.secretKey)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("s3ds mgmt %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("s3ds mgmt %s %s: read body: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &APIError{Method: method, Path: path, Status: resp.StatusCode, Body: sanitize(raw)}
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("s3ds mgmt %s %s: decode response: %w", method, path, err)
	}
	return nil
}

var secretRE = regexp.MustCompile(`(?i)("?secret_?key"?\s*[:=]\s*"?)[^",}\s]+`)

// sanitize truncates a response body for error messages and redacts any
// secret key it may echo.
func sanitize(raw []byte) string {
	s := secretRE.ReplaceAllString(string(raw), "${1}<redacted>")
	s = strings.TrimSpace(s)
	if len(s) > 512 {
		s = s[:512] + "..."
	}
	return s
}

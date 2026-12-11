// Package fake is an in-memory S3DS used by tests. It serves the subset of
// the S3 API and of the management REST API that the driver and the e2e
// workload use, and enforces the S3DS rules that matter to the driver:
//
//   - only root users create buckets and manage sub-users (HTTP Basic auth);
//   - a user must be disabled before deletion;
//   - bucket policies: Version "2008-10-17", Statement array, Principal
//     {"DDN": [...]}, Resource equal to the bucket name, known actions only;
//   - sub-users only reach objects through bucket-policy Allow statements;
//   - DeleteBucket requires an empty bucket;
//   - anything unexpected returns 501, so stray calls fail tests loudly.
//
// Request signatures are not verified; the caller is identified by the
// accesskey in the SigV4 Authorization header.
//
// Two extra endpoints exist only in the fake, for e2e checks:
// GET /_fake/state (users without secrets, buckets) and
// POST /_fake/empty?bucket=NAME (drop all objects).
package fake

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// User is an S3DS user.
type User struct {
	AccessKey string `json:"accesskey"`
	SecretKey string `json:"-"`
	Tag       string `json:"tag"`
	UUID      string `json:"uuid"`
	RootUUID  string `json:"root_uuid"`
	Type      string `json:"user_type"` // ROOT_USER or SUB_USER
	Enabled   bool   `json:"enabled"`
}

// Quota is a bucket quota.
type Quota struct {
	BlockHard string `json:"block_hard"`
	InodeHard int64  `json:"inode_hard"`
}

// Bucket is an S3DS bucket.
type Bucket struct {
	Name       string   `json:"name"`
	OwnerUUID  string   `json:"owner_uuid"`
	Directory  string   `json:"directory,omitempty"`
	Objects    []string `json:"objects"`
	Policy     string   `json:"policy,omitempty"`
	Ownership  string   `json:"ownership,omitempty"`
	Versioning bool     `json:"versioning"`
	Quota      *Quota   `json:"quota,omitempty"`

	data map[string][]byte
}

// Server is a fake S3DS. S3 and management API share one listener; set both
// s3Endpoint and mgmtEndpoint to the same URL.
type Server struct {
	// Set by New only (httptest listener for unit tests).
	*httptest.Server

	mu      sync.Mutex
	users   map[string]*User // by accesskey
	buckets map[string]*Bucket
	calls   []string
	fail    map[string]failure
}

type failure struct {
	status int
	left   int
}

// NewServer returns a fake S3DS without a listener; serve it with
// http.ListenAndServe(addr, s).
func NewServer() *Server {
	return &Server{users: map[string]*User{}, buckets: map[string]*Bucket{}, fail: map[string]failure{}}
}

// New starts a fake S3DS on a local httptest listener.
func New() *Server {
	s := NewServer()
	s.Server = httptest.NewServer(s)
	return s
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case strings.HasPrefix(r.URL.Path, "/_fake/"):
		s.serveDebug(w, r)
	case strings.HasPrefix(r.URL.Path, "/mgmt/"):
		s.serveMgmt(w, r)
	default:
		s.serveS3(w, r)
	}
}

// AddRootUser creates an enabled root user with random keys.
func (s *Server) AddRootUser(tag string) User {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.newUser(tag, "ROOT_USER", "", "", "")
}

// AddRootUserWithKeys creates an enabled root user with the given keys.
func (s *Server) AddRootUserWithKeys(tag, accessKey, secretKey string) User {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.newUser(tag, "ROOT_USER", "", accessKey, secretKey)
}

// AddSubUser creates a sub-user of root directly (bypassing the driver).
func (s *Server) AddSubUser(root User, tag string) User {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.newUser(tag, "SUB_USER", root.UUID, "", "")
}

// PutObject stores an object in a bucket (bypassing auth).
func (s *Server) PutObject(bucket, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.buckets[bucket]; b != nil {
		b.put(key, []byte("x"))
	}
}

// Bucket returns a copy of a bucket.
func (s *Server) Bucket(name string) (Bucket, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.buckets[name]
	if !ok {
		return Bucket{}, false
	}
	return b.snapshot(), true
}

// CreateBucketAs creates a bucket owned by u (bypassing the driver).
func (s *Server) CreateBucketAs(u User, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buckets[name] = &Bucket{Name: name, OwnerUUID: u.UUID}
}

// RemoveBucket deletes a bucket and everything in it, as an administrator
// acting outside the driver would.
func (s *Server) RemoveBucket(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.buckets, name)
}

// DeleteUser removes a user, as an administrator or another tool acting
// outside the driver would. Bucket policies naming it are left as they are.
func (s *Server) DeleteUser(accessKey string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.users, accessKey)
}

// User returns a copy of the user with the given accesskey.
func (s *Server) User(accessKey string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[accessKey]
	if !ok {
		return User{}, false
	}
	return *u, true
}

// SubUsers returns the sub-users of root, sorted by tag.
func (s *Server) SubUsers(root User) []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []User
	for _, u := range s.users {
		if u.Type == "SUB_USER" && u.RootUUID == root.UUID {
			out = append(out, *u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	return out
}

// FailNext makes the next call matching "METHOD kind" fail with status, e.g.
// FailNext("PUT policy", 500).
func (s *Server) FailNext(call string, status int) { s.FailTimes(call, status, 1) }

// FailTimes makes the next n calls matching "METHOD kind" fail with status.
// The AWS SDK retries 5xx responses, so simulating an outage needs n >= 3.
func (s *Server) FailTimes(call string, status, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail[call] = failure{status: status, left: n}
}

// Calls returns the calls received so far, as "METHOD kind".
func (s *Server) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func (s *Server) newUser(tag, typ, rootUUID, accessKey, secretKey string) *User {
	if accessKey == "" {
		accessKey = "AKIA" + strings.ToUpper(randHex(8))
	}
	if secretKey == "" {
		secretKey = randHex(20)
	}
	u := &User{AccessKey: accessKey, SecretKey: secretKey, Tag: tag, UUID: randHex(20), Type: typ, Enabled: true}
	u.RootUUID = rootUUID
	if typ == "ROOT_USER" {
		u.RootUUID = u.UUID
	}
	s.users[u.AccessKey] = u
	return u
}

func (b *Bucket) put(key string, body []byte) {
	if b.data == nil {
		b.data = map[string][]byte{}
	}
	if _, ok := b.data[key]; !ok {
		b.Objects = append(b.Objects, key)
		sort.Strings(b.Objects)
	}
	b.data[key] = body
}

func (b *Bucket) remove(key string) {
	delete(b.data, key)
	b.Objects = slices.DeleteFunc(b.Objects, func(k string) bool { return k == key })
}

func (b *Bucket) snapshot() Bucket {
	c := *b
	c.Objects = slices.Clone(b.Objects)
	if c.Objects == nil {
		c.Objects = []string{}
	}
	c.data = nil
	return c
}

func (s *Server) record(w http.ResponseWriter, call string) bool {
	s.calls = append(s.calls, call)
	if f, ok := s.fail[call]; ok {
		if f.left--; f.left <= 0 {
			delete(s.fail, call)
		} else {
			s.fail[call] = f
		}
		code := "InternalError"
		if f.status == http.StatusBadRequest {
			code = "InvalidArgument"
		}
		s3Error(w, f.status, code, "injected failure")
		return false
	}
	return true
}

// ---- debug endpoints (fake only) --------------------------------------------

func (s *Server) serveDebug(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/_fake/state" && r.Method == http.MethodGet:
		users := make([]User, 0, len(s.users))
		for _, u := range s.users {
			users = append(users, *u)
		}
		sort.Slice(users, func(i, j int) bool { return users[i].Tag < users[j].Tag })
		buckets := make([]Bucket, 0, len(s.buckets))
		for _, b := range s.buckets {
			buckets = append(buckets, b.snapshot())
		}
		sort.Slice(buckets, func(i, j int) bool { return buckets[i].Name < buckets[j].Name })
		writeJSON(w, http.StatusOK, map[string]any{"users": users, "buckets": buckets})
	case r.URL.Path == "/_fake/empty" && r.Method == http.MethodPost:
		b := s.buckets[r.URL.Query().Get("bucket")]
		if b == nil {
			http.Error(w, "no such bucket", http.StatusNotFound)
			return
		}
		b.Objects, b.data = nil, nil
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "", http.StatusNotFound)
	}
}

// ---- management API -------------------------------------------------------

func (s *Server) serveMgmt(w http.ResponseWriter, r *http.Request) {
	ak, sk, ok := r.BasicAuth()
	caller := s.users[ak]
	if !ok || caller == nil || caller.SecretKey != sk || !caller.Enabled {
		http.Error(w, `{"message":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if caller.Type != "ROOT_USER" {
		http.Error(w, `{"message":"sub-users cannot use the management API"}`, http.StatusForbidden)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/mgmt/")
	switch {
	case path == "accesskeys" && r.Method == http.MethodGet:
		if !s.record(w, "GET accesskeys") {
			return
		}
		var out []map[string]any
		for _, u := range s.users {
			if u.UUID == caller.UUID || (u.Type == "SUB_USER" && u.RootUUID == caller.UUID) {
				out = append(out, userJSON(u))
			}
		}
		writeJSON(w, http.StatusOK, out)

	case path == "accesskeys" && r.Method == http.MethodPost:
		if !s.record(w, "POST accesskeys") {
			return
		}
		var in struct {
			Tag string `json:"tag"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		writeJSON(w, http.StatusOK, userJSON(s.newUser(in.Tag, "SUB_USER", caller.UUID, "", "")))

	case strings.HasPrefix(path, "accesskeys/"):
		id := strings.TrimPrefix(path, "accesskeys/")
		if r.URL.Query().Get("type") != "accesskey" {
			http.Error(w, `{"message":"fake only supports type=accesskey"}`, http.StatusNotImplemented)
			return
		}
		u := s.users[id]
		if u == nil || u.Type != "SUB_USER" || u.RootUUID != caller.UUID {
			http.Error(w, `{"message":"User not found"}`, http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPut:
			if !s.record(w, "PUT accesskey") {
				return
			}
			var in struct {
				Enabled *bool `json:"enabled"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Enabled != nil {
				u.Enabled = *in.Enabled
			}
			writeJSON(w, http.StatusOK, userJSON(u))
		case http.MethodDelete:
			if !s.record(w, "DELETE accesskey") {
				return
			}
			if u.Enabled {
				http.Error(w, `{"message":"User must be disabled before deletion"}`, http.StatusBadRequest)
				return
			}
			delete(s.users, id)
			writeJSON(w, http.StatusOK, userJSON(u))
		default:
			http.Error(w, "", http.StatusNotImplemented)
		}

	case strings.HasPrefix(path, "bucket/quota/"):
		parts := strings.Split(strings.TrimPrefix(path, "bucket/quota/"), "/")
		if len(parts) != 2 || parts[0] != caller.AccessKey {
			http.Error(w, `{"message":"forbidden"}`, http.StatusForbidden)
			return
		}
		b := s.buckets[parts[1]]
		if b == nil || b.OwnerUUID != caller.UUID {
			http.Error(w, `{"message":"bucket not found"}`, http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPut:
			if !s.record(w, "PUT quota") {
				return
			}
			var in Quota
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.BlockHard == "" || in.InodeHard == 0 {
				http.Error(w, `{"message":"block_hard and inode_hard are required"}`, http.StatusBadRequest)
				return
			}
			b.Quota = &in
			writeJSON(w, http.StatusOK, map[string]any{"bucket_name": b.Name})
		case http.MethodDelete:
			if !s.record(w, "DELETE quota") {
				return
			}
			b.Quota = nil
			writeJSON(w, http.StatusOK, map[string]any{"message": "Quota cleared successfully"})
		default:
			http.Error(w, "", http.StatusNotImplemented)
		}

	default:
		http.Error(w, "", http.StatusNotImplemented)
	}
}

func userJSON(u *User) map[string]any {
	m := map[string]any{
		"accesskey": u.AccessKey, "secretkey": u.SecretKey, "tag": u.Tag,
		"uuid": u.UUID, "root_uuid": u.RootUUID, "user_type": u.Type, "enabled": u.Enabled,
	}
	if u.Type == "ROOT_USER" {
		m["fsuid"], m["fspaths"], m["user_bucket_path"] = nil, nil, nil
		m["quotalimit"], m["current_usage"] = "UNLIMITED", 0
	}
	return m
}

// ---- S3 API ----------------------------------------------------------------

func (s *Server) serveS3(w http.ResponseWriter, r *http.Request) {
	caller := s.users[sigV4AccessKey(r.Header.Get("Authorization"))]
	if caller == nil {
		s3Error(w, http.StatusForbidden, "InvalidAccessKeyId", "unknown access key")
		return
	}
	if !caller.Enabled {
		s3Error(w, http.StatusForbidden, "AccessDenied", "access key disabled")
		return
	}
	name, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if name == "" {
		s3Error(w, http.StatusNotImplemented, "NotImplemented", "service-level calls are not supported by the fake")
		return
	}
	q := r.URL.Query()
	b := s.buckets[name]

	if key != "" {
		s.serveObject(w, r, caller, b, key)
		return
	}

	kind := "bucket"
	for _, sub := range []string{"policy", "ownershipControls", "versioning", "acl", "versions"} {
		if q.Has(sub) {
			kind = sub
		}
	}
	if q.Get("list-type") == "2" {
		kind = "list"
	}
	if !s.record(w, r.Method+" "+kind) {
		return
	}

	if kind == "bucket" && r.Method == http.MethodPut {
		if caller.Type != "ROOT_USER" {
			s3Error(w, http.StatusForbidden, "AccessDenied", "sub-users cannot create buckets")
			return
		}
		if b != nil {
			if b.OwnerUUID == caller.UUID {
				s3Error(w, http.StatusConflict, "BucketAlreadyOwnedByYou", "already owned by you")
			} else {
				s3Error(w, http.StatusConflict, "BucketAlreadyExists", "bucket name taken")
			}
			return
		}
		s.buckets[name] = &Bucket{Name: name, OwnerUUID: caller.UUID, Directory: r.Header.Get("x-ddn-specified-directory")}
		w.Header().Set("Location", "/"+name)
		w.WriteHeader(http.StatusOK)
		return
	}

	if b == nil {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s3Error(w, http.StatusNotFound, "NoSuchBucket", "no such bucket")
		return
	}
	owner := b.OwnerUUID == caller.UUID

	switch {
	case kind == "bucket" && r.Method == http.MethodHead:
		if !owner && !s.policyAllows(b, caller, "s3:ListBucket") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)

	case kind == "list" && r.Method == http.MethodGet:
		if !owner && !s.policyAllows(b, caller, "s3:ListBucket") {
			s3Error(w, http.StatusForbidden, "AccessDenied", "denied")
			return
		}
		maxKeys := 1000
		if v, err := strconv.Atoi(q.Get("max-keys")); err == nil && v >= 0 {
			maxKeys = v
		}
		prefix := q.Get("prefix")
		var keys []string
		for _, k := range b.Objects {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		truncated := len(keys) > maxKeys
		if truncated {
			keys = keys[:maxKeys]
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>%s</Name><Prefix>%s</Prefix><KeyCount>%d</KeyCount><MaxKeys>%d</MaxKeys><IsTruncated>%t</IsTruncated>`,
			name, prefix, len(keys), maxKeys, truncated)
		for _, k := range keys {
			fmt.Fprintf(&sb, `<Contents><Key>%s</Key><Size>%d</Size></Contents>`, k, len(b.data[k]))
		}
		sb.WriteString(`</ListBucketResult>`)
		writeXML(w, sb.String())

	case kind == "versions" && r.Method == http.MethodGet:
		if !owner {
			s3Error(w, http.StatusForbidden, "AccessDenied", "denied")
			return
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, `<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>%s</Name><IsTruncated>false</IsTruncated>`, name)
		if len(b.Objects) > 0 {
			fmt.Fprintf(&sb, `<Version><Key>%s</Key><VersionId>null</VersionId><IsLatest>true</IsLatest></Version>`, b.Objects[0])
		}
		sb.WriteString(`</ListVersionsResult>`)
		writeXML(w, sb.String())

	case kind == "bucket" && r.Method == http.MethodDelete:
		if !owner {
			s3Error(w, http.StatusForbidden, "AccessDenied", "only the owner can delete a bucket")
			return
		}
		if len(b.Objects) > 0 {
			s3Error(w, http.StatusConflict, "BucketNotEmpty", "The bucket you tried to delete is not empty")
			return
		}
		delete(s.buckets, name)
		w.WriteHeader(http.StatusNoContent)

	case kind == "acl" && r.Method == http.MethodGet:
		if !owner {
			s3Error(w, http.StatusForbidden, "AccessDenied", "denied")
			return
		}
		writeXML(w, fmt.Sprintf(`<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>%s</ID></Owner><AccessControlList></AccessControlList></AccessControlPolicy>`, b.OwnerUUID))

	case kind == "policy":
		if !owner {
			s3Error(w, http.StatusForbidden, "AccessDenied", "only the bucket owner manages its policy")
			return
		}
		switch r.Method {
		case http.MethodGet:
			if b.Policy == "" {
				s3Error(w, http.StatusNotFound, "NoSuchBucketPolicy", "The bucket policy does not exist")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, reorderActions(b.Policy))
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			if msg := s.validatePolicy(name, body); msg != "" {
				s3Error(w, http.StatusBadRequest, "MalformedPolicy", msg)
				return
			}
			b.Policy = string(body)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			b.Policy = ""
			w.WriteHeader(http.StatusNoContent)
		}

	case kind == "ownershipControls" && r.Method == http.MethodPut:
		if !owner {
			s3Error(w, http.StatusForbidden, "AccessDenied", "denied")
			return
		}
		body, _ := io.ReadAll(r.Body)
		for _, o := range []string{"BucketOwnerEnforced", "BucketOwnerPreferred", "ObjectWriter"} {
			if strings.Contains(string(body), "<ObjectOwnership>"+o+"</ObjectOwnership>") {
				b.Ownership = o
			}
		}
		w.WriteHeader(http.StatusOK)

	case kind == "versioning" && r.Method == http.MethodPut:
		if !owner {
			s3Error(w, http.StatusForbidden, "AccessDenied", "denied")
			return
		}
		body, _ := io.ReadAll(r.Body)
		b.Versioning = strings.Contains(string(body), "<Status>Enabled</Status>")
		w.WriteHeader(http.StatusOK)

	default:
		s3Error(w, http.StatusNotImplemented, "NotImplemented", r.Method+" "+kind+" is not supported by the fake")
	}
}

// serveObject handles PUT/GET/HEAD/DELETE on one object. The bucket owner is
// always allowed; anyone else needs a bucket-policy Allow for the action.
func (s *Server) serveObject(w http.ResponseWriter, r *http.Request, caller *User, b *Bucket, key string) {
	if !s.record(w, r.Method+" object") {
		return
	}
	if b == nil {
		s3Error(w, http.StatusNotFound, "NoSuchBucket", "no such bucket")
		return
	}
	if len(r.URL.Query()) > 0 && !r.URL.Query().Has("x-id") {
		s3Error(w, http.StatusNotImplemented, "NotImplemented", "object sub-resources are not supported by the fake")
		return
	}
	action := map[string]string{
		http.MethodPut: "s3:PutObject", http.MethodGet: "s3:GetObject",
		http.MethodHead: "s3:GetObject", http.MethodDelete: "s3:DeleteObject",
	}[r.Method]
	if action == "" {
		s3Error(w, http.StatusNotImplemented, "NotImplemented", r.Method+" object")
		return
	}
	if b.OwnerUUID != caller.UUID && !s.policyAllows(b, caller, action) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		s3Error(w, http.StatusForbidden, "AccessDenied", "Access Denied")
		return
	}
	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		b.put(key, body)
		w.Header().Set("ETag", `"fake"`)
		w.WriteHeader(http.StatusOK)
	case http.MethodGet, http.MethodHead:
		body, ok := b.data[key]
		if !ok {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			s3Error(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("ETag", `"fake"`)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	case http.MethodDelete:
		b.remove(key)
		w.WriteHeader(http.StatusNoContent)
	}
}

var policyActions = []string{
	"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
	"s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
	"s3:PutObjectAcl", "s3:GetObjectAcl", "s3:BypassGovernanceRetention", "s3:*", "*",
}

// validatePolicy applies the S3DS bucket-policy rules; it returns "" if valid.
// Like S3DS, it refuses a policy naming a user that does not exist (a
// deleted user, for instance): "Invalid principal in policy".
func (s *Server) validatePolicy(bucket string, body []byte) string {
	var doc struct {
		Version   string            `json:"Version"`
		Statement []json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "Policy is not valid JSON or Statement is not an array"
	}
	if doc.Version != "" && doc.Version != "2008-10-17" {
		return "Policy has invalid version"
	}
	if len(doc.Statement) == 0 {
		return "Missing required field Statement"
	}
	for _, raw := range doc.Statement {
		var st struct {
			Effect    string          `json:"Effect"`
			Principal json.RawMessage `json:"Principal"`
			Action    json.RawMessage `json:"Action"`
			Resource  json.RawMessage `json:"Resource"`
		}
		if err := json.Unmarshal(raw, &st); err != nil {
			return "Invalid statement"
		}
		if st.Effect != "Allow" && st.Effect != "Deny" {
			return "Missing required field Effect"
		}
		var principal struct {
			DDN json.RawMessage `json:"DDN"`
		}
		if json.Unmarshal(st.Principal, &principal) != nil || len(principal.DDN) == 0 {
			return "Invalid principal in policy"
		}
		var uuids []string
		if json.Unmarshal(principal.DDN, &uuids) != nil {
			var one string
			if json.Unmarshal(principal.DDN, &one) != nil {
				return "Invalid principal in policy"
			}
			uuids = []string{one}
		}
		for _, id := range uuids {
			if id != "*" && !s.uuidExists(id) {
				return "Invalid principal in policy"
			}
		}
		var resource string
		if json.Unmarshal(st.Resource, &resource) != nil || resource != bucket {
			return "Policy has invalid resource"
		}
		var actions []string
		if json.Unmarshal(st.Action, &actions) != nil {
			var one string
			if json.Unmarshal(st.Action, &one) != nil {
				return "Policy has invalid action"
			}
			actions = []string{one}
		}
		for _, a := range actions {
			if !slices.ContainsFunc(policyActions, func(p string) bool { return strings.EqualFold(p, a) }) {
				return "Policy has invalid action"
			}
		}
	}
	return ""
}

func (s *Server) uuidExists(id string) bool {
	for _, u := range s.users {
		if u.UUID == id {
			return true
		}
	}
	return false
}

func (s *Server) policyAllows(b *Bucket, u *User, action string) bool {
	if b.Policy == "" {
		return false
	}
	var doc struct {
		Statement []struct {
			Effect    string `json:"Effect"`
			Principal struct {
				DDN []string `json:"DDN"`
			} `json:"Principal"`
			Action []string `json:"Action"`
		} `json:"Statement"`
	}
	if json.Unmarshal([]byte(b.Policy), &doc) != nil {
		return false
	}
	for _, st := range doc.Statement {
		if st.Effect == "Allow" && slices.Contains(st.Principal.DDN, u.UUID) && slices.Contains(st.Action, action) {
			return true
		}
	}
	return false
}

func sigV4AccessKey(auth string) string {
	_, rest, ok := strings.Cut(auth, "Credential=")
	if !ok {
		return ""
	}
	ak, _, _ := strings.Cut(rest, "/")
	return ak
}

func s3Error(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message><RequestId>fake</RequestId></Error>`, code, msg)
}

func writeXML(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>`+body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// reorderActions returns the policy with each statement's Action list
// reversed, as S3DS returns actions in its own order (observed on 6.x).
func reorderActions(doc string) string {
	var p map[string]any
	if json.Unmarshal([]byte(doc), &p) != nil {
		return doc
	}
	stmts, _ := p["Statement"].([]any)
	for _, st := range stmts {
		if m, ok := st.(map[string]any); ok {
			if acts, ok := m["Action"].([]any); ok {
				slices.Reverse(acts)
			}
		}
	}
	out, err := json.Marshal(p)
	if err != nil {
		return doc
	}
	return string(out)
}

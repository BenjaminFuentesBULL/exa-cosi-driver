// Package policy edits S3DS bucket policies.
//
// S3DS keeps one policy document per bucket and has its own dialect:
// Version "2008-10-17", Statement always an array, Principal {"DDN": [uuid]},
// Resource equal to the bare bucket name. The driver owns only the statements
// whose Sid starts with SidPrefix; every other statement and every unknown
// field is preserved byte for byte.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Version is the only policy version S3DS accepts for bucket policies.
const Version = "2008-10-17"

// SidPrefix marks statements managed by this driver.
const SidPrefix = "cosi"

// ActionsReadOnly and ActionsReadWrite are the bucket-policy actions granted
// for each access mode. S3DS rejects partial wildcards and does not include
// HEAD Bucket in s3:*, so actions are listed explicitly. s3:ListBucket covers
// ListObjects(V2) and HEAD Bucket.
var (
	ActionsReadOnly  = []string{"s3:GetObject", "s3:ListBucket"}
	ActionsReadWrite = []string{
		"s3:GetObject", "s3:ListBucket",
		"s3:PutObject", "s3:DeleteObject",
		"s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
	}
)

var sidSafe = regexp.MustCompile(`[^A-Za-z0-9]`)

// SidFor returns the deterministic statement id for a driver-managed account.
func SidFor(accountID string) string {
	return SidPrefix + sidSafe.ReplaceAllString(accountID, "")
}

// Statement is a driver-managed statement.
type Statement struct {
	Sid       string    `json:"Sid"`
	Effect    string    `json:"Effect"`
	Principal Principal `json:"Principal"`
	Action    []string  `json:"Action"`
	Resource  string    `json:"Resource"`
}

// Principal is the S3DS principal block.
type Principal struct {
	DDN []string `json:"DDN"`
}

// NewStatement builds the Allow statement granting actions on bucket to the
// S3DS user with the given UUID.
func NewStatement(accountID, userUUID, bucket string, actions []string) Statement {
	return Statement{
		Sid:       SidFor(accountID),
		Effect:    "Allow",
		Principal: Principal{DDN: []string{userUUID}},
		Action:    append([]string(nil), actions...),
		Resource:  bucket,
	}
}

// Document is a bucket policy with unknown content preserved.
type Document struct {
	fields     map[string]json.RawMessage // top-level fields other than Statement
	statements []json.RawMessage
}

// Parse decodes a policy. An empty input yields an empty document.
func Parse(data []byte) (*Document, error) {
	d := &Document{fields: map[string]json.RawMessage{}}
	if len(bytes.TrimSpace(data)) == 0 {
		return d, nil
	}
	if err := json.Unmarshal(data, &d.fields); err != nil {
		return nil, fmt.Errorf("decode bucket policy: %w", err)
	}
	if raw, ok := d.fields["Statement"]; ok {
		delete(d.fields, "Statement")
		trimmed := bytes.TrimSpace(raw)
		switch {
		case len(trimmed) > 0 && trimmed[0] == '[':
			if err := json.Unmarshal(raw, &d.statements); err != nil {
				return nil, fmt.Errorf("decode bucket policy statements: %w", err)
			}
		case len(trimmed) > 0 && trimmed[0] == '{':
			d.statements = []json.RawMessage{raw}
		default:
			return nil, fmt.Errorf("decode bucket policy: unexpected Statement value %s", trimmed)
		}
	}
	return d, nil
}

// Empty reports whether the document has no statement left.
func (d *Document) Empty() bool { return len(d.statements) == 0 }

// Upsert replaces the statement with the same Sid, or appends it. It reports
// whether the document changed.
func (d *Document) Upsert(s Statement) (bool, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return false, err
	}
	for i, existing := range d.statements {
		if sidOf(existing) == s.Sid {
			if jsonEqual(existing, raw) {
				return false, nil
			}
			d.statements[i] = raw
			return true, nil
		}
	}
	d.statements = append(d.statements, raw)
	return true, nil
}

// Remove drops the driver-managed statement for accountID, and any other
// driver-managed statement naming userUUID (if not empty). It reports whether
// the document changed. Statements not created by the driver are never
// touched.
func (d *Document) Remove(accountID, userUUID string) bool {
	sid := SidFor(accountID)
	kept := d.statements[:0]
	changed := false
	for _, st := range d.statements {
		s := sidOf(st)
		owned := strings.HasPrefix(s, SidPrefix)
		if owned && (s == sid || (userUUID != "" && namesPrincipal(st, userUUID))) {
			changed = true
			continue
		}
		kept = append(kept, st)
	}
	d.statements = kept
	return changed
}

// Has reports whether a statement with the Sid for accountID exists.
func (d *Document) Has(accountID string) bool {
	sid := SidFor(accountID)
	for _, st := range d.statements {
		if sidOf(st) == sid {
			return true
		}
	}
	return false
}

// Pruned describes a principal dropped by PruneUnknownPrincipals.
type Pruned struct {
	Sid       string
	Principal string
}

// PruneUnknownPrincipals drops, from every statement whatever its Sid, the DDN
// principals for which known returns false ("*" is always kept). A statement
// left without principals is removed; a statement keeping some is rewritten
// with only those. S3DS refuses a whole policy as soon as one principal names
// a deleted user, so a statement left behind by another tool for a deleted
// user would otherwise block every later change to the bucket policy. It
// returns what was dropped.
func (d *Document) PruneUnknownPrincipals(known func(uuid string) bool) ([]Pruned, error) {
	var dropped []Pruned
	kept := d.statements[:0]
	for _, st := range d.statements {
		principals := principalsOf(st)
		if len(principals) == 0 {
			kept = append(kept, st)
			continue
		}
		var keep []string
		for _, p := range principals {
			if p == "*" || known(p) {
				keep = append(keep, p)
			} else {
				dropped = append(dropped, Pruned{Sid: sidOf(st), Principal: p})
			}
		}
		switch {
		case len(keep) == len(principals):
			kept = append(kept, st)
		case len(keep) == 0:
			// every principal is gone: drop the statement
		default:
			raw, err := withPrincipals(st, keep)
			if err != nil {
				return nil, err
			}
			kept = append(kept, raw)
		}
	}
	d.statements = kept
	return dropped, nil
}

// withPrincipals returns the statement with its DDN principals replaced,
// every other field preserved.
func withPrincipals(raw json.RawMessage, principals []string) (json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	var principal map[string]json.RawMessage
	if err := json.Unmarshal(fields["Principal"], &principal); err != nil {
		return nil, err
	}
	ddn, err := json.Marshal(principals)
	if err != nil {
		return nil, err
	}
	principal["DDN"] = ddn
	if fields["Principal"], err = json.Marshal(principal); err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}

// Managed is a driver-managed statement found in a document.
type Managed struct {
	Sid        string
	Principals []string // S3DS user UUIDs
}

// Managed returns the statements created by the driver.
func (d *Document) Managed() []Managed {
	var out []Managed
	for _, st := range d.statements {
		if sid := sidOf(st); strings.HasPrefix(sid, SidPrefix) {
			out = append(out, Managed{Sid: sid, Principals: principalsOf(st)})
		}
	}
	return out
}

// Marshal encodes the document, defaulting Version to the S3DS value.
func (d *Document) Marshal() ([]byte, error) {
	out := make(map[string]json.RawMessage, len(d.fields)+2)
	for k, v := range d.fields {
		out[k] = v
	}
	if _, ok := out["Version"]; !ok {
		out["Version"] = json.RawMessage(`"` + Version + `"`)
	}
	stmts := d.statements
	if stmts == nil {
		stmts = []json.RawMessage{}
	}
	raw, err := json.Marshal(stmts)
	if err != nil {
		return nil, err
	}
	out["Statement"] = raw
	return json.Marshal(out)
}

func sidOf(raw json.RawMessage) string {
	var s struct {
		Sid string `json:"Sid"`
	}
	_ = json.Unmarshal(raw, &s)
	return s.Sid
}

func namesPrincipal(raw json.RawMessage, uuid string) bool {
	for _, p := range principalsOf(raw) {
		if p == uuid {
			return true
		}
	}
	return false
}

// principalsOf returns the DDN principals of a statement ("DDN" may be a
// list or a single string).
func principalsOf(raw json.RawMessage) []string {
	var s struct {
		Principal struct {
			DDN json.RawMessage `json:"DDN"`
		} `json:"Principal"`
	}
	if json.Unmarshal(raw, &s) != nil || len(s.Principal.DDN) == 0 {
		return nil
	}
	var list []string
	if json.Unmarshal(s.Principal.DDN, &list) == nil {
		return list
	}
	var single string
	if json.Unmarshal(s.Principal.DDN, &single) == nil && single != "" {
		return []string{single}
	}
	return nil
}

// jsonEqual compares two statements semantically: S3DS returns a policy with
// its Action list reordered, and lists of strings in a policy (Action,
// Resource, principals) are sets.
func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(canonical(x))
	ya, _ := json.Marshal(canonical(y))
	return bytes.Equal(xa, ya)
}

// canonical sorts every list made only of strings (maps are already
// marshalled with sorted keys).
func canonical(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			t[k] = canonical(e)
		}
		return t
	case []any:
		strs := make([]string, 0, len(t))
		for i, e := range t {
			t[i] = canonical(e)
			if s, ok := e.(string); ok {
				strs = append(strs, s)
			}
		}
		if len(strs) == len(t) {
			slices.Sort(strs)
			for i, s := range strs {
				t[i] = s
			}
		}
		return t
	default:
		return v
	}
}

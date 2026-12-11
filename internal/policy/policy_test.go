package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func statements(t *testing.T, d *Document) []map[string]any {
	t.Helper()
	raw, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Version   string           `json:"Version"`
		Statement []map[string]any `json:"Statement"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.Version != Version {
		t.Fatalf("version = %q", out.Version)
	}
	return out.Statement
}

func TestUpsertIntoEmpty(t *testing.T) {
	d, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := d.Upsert(NewStatement("AKIA1", "uuid1", "b", ActionsReadOnly))
	if err != nil || !changed {
		t.Fatalf("Upsert = %v, %v", changed, err)
	}
	st := statements(t, d)
	if len(st) != 1 || st[0]["Sid"] != "cosiAKIA1" || st[0]["Resource"] != "b" {
		t.Fatalf("statements = %v", st)
	}
	if p := st[0]["Principal"].(map[string]any)["DDN"].([]any); len(p) != 1 || p[0] != "uuid1" {
		t.Fatalf("principal = %v", p)
	}
}

func TestUpsertIsIdempotentAndReplaces(t *testing.T) {
	d, _ := Parse(nil)
	s := NewStatement("AKIA1", "uuid1", "b", ActionsReadOnly)
	_, _ = d.Upsert(s)
	if changed, _ := d.Upsert(s); changed {
		t.Fatalf("same statement reported as a change")
	}
	changed, _ := d.Upsert(NewStatement("AKIA1", "uuid1", "b", ActionsReadWrite))
	if !changed {
		t.Fatalf("new actions not applied")
	}
	if st := statements(t, d); len(st) != 1 || len(st[0]["Action"].([]any)) != len(ActionsReadWrite) {
		t.Fatalf("statements = %v", st)
	}
}

func TestForeignContentIsPreserved(t *testing.T) {
	in := `{"Id":"p1","Version":"2008-10-17","Statement":[{"Sid":"Office","Effect":"Deny","Principal":{"DDN":["*"]},"Action":"s3:DeleteObject","Resource":"b","Condition":{"NotIpAddress":{"aws:SourceIp":["10.0.0.0/8"]}}}]}`
	d, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.Upsert(NewStatement("AKIA1", "uuid1", "b", ActionsReadOnly))
	raw, _ := d.Marshal()
	for _, want := range []string{`"Id":"p1"`, `"Sid":"Office"`, `"NotIpAddress"`, `"Action":"s3:DeleteObject"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("lost %s in %s", want, raw)
		}
	}
	if !d.Remove("AKIA1", "uuid1") {
		t.Fatalf("Remove reported no change")
	}
	if st := statements(t, d); len(st) != 1 || st[0]["Sid"] != "Office" {
		t.Fatalf("statements = %v", st)
	}
}

func TestRemoveNeverTouchesForeignStatementsNamingTheUser(t *testing.T) {
	in := `{"Statement":[{"Sid":"Manual","Effect":"Allow","Principal":{"DDN":["uuid1"]},"Action":["s3:GetObject"],"Resource":"b"}]}`
	d, _ := Parse([]byte(in))
	if d.Remove("AKIA1", "uuid1") {
		t.Fatalf("removed a statement the driver does not own")
	}
}

func TestRemoveByPrincipalCleansStaleDriverStatements(t *testing.T) {
	in := `{"Statement":[{"Sid":"cosiOLDKEY","Effect":"Allow","Principal":{"DDN":"uuid1"},"Action":["s3:GetObject"],"Resource":"b"}]}`
	d, _ := Parse([]byte(in))
	if !d.Remove("AKIA1", "uuid1") || !d.Empty() {
		t.Fatalf("stale driver statement naming uuid1 not removed")
	}
}

func TestSingleStatementObjectIsAccepted(t *testing.T) {
	d, err := Parse([]byte(`{"Statement":{"Sid":"x","Effect":"Allow"}}`))
	if err != nil || d.Empty() {
		t.Fatalf("Parse = %v, empty=%v", err, d.Empty())
	}
	if _, err := Parse([]byte(`{"Statement":"nope"}`)); err == nil {
		t.Fatalf("invalid Statement accepted")
	}
}

func TestSidForStripsSeparators(t *testing.T) {
	if got := SidFor("AKIA-12/x"); got != "cosiAKIA12x" {
		t.Fatalf("SidFor = %q", got)
	}
}

func TestManagedListsOnlyDriverStatements(t *testing.T) {
	in := `{"Statement":[
		{"Sid":"Manual","Effect":"Allow","Principal":{"DDN":["uuid0"]},"Action":["s3:GetObject"],"Resource":"b"},
		{"Sid":"cosiAKIA1","Effect":"Allow","Principal":{"DDN":["uuid1"]},"Action":["s3:GetObject"],"Resource":"b"},
		{"Sid":"cosiAKIA2","Effect":"Allow","Principal":{"DDN":"uuid2"},"Action":["s3:GetObject"],"Resource":"b"}]}`
	d, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	got := d.Managed()
	if len(got) != 2 || got[0].Sid != "cosiAKIA1" || got[0].Principals[0] != "uuid1" ||
		got[1].Sid != "cosiAKIA2" || len(got[1].Principals) != 1 || got[1].Principals[0] != "uuid2" {
		t.Fatalf("Managed() = %+v", got)
	}
	empty, _ := Parse(nil)
	if m := empty.Managed(); len(m) != 0 {
		t.Fatalf("empty policy: %+v", m)
	}
}

// S3DS returns the Action list reordered: that is not a change.
func TestUpsertIgnoresActionOrder(t *testing.T) {
	stored := `{"Version":"2008-10-17","Statement":[{"Sid":"cosiAKIA1","Effect":"Allow","Principal":{"DDN":["u1"]},` +
		`"Action":["s3:PutObject","s3:GetObject","s3:DeleteObject","s3:AbortMultipartUpload","s3:ListMultipartUploadParts","s3:ListBucket"],"Resource":"b"}]}`
	d, err := Parse([]byte(stored))
	if err != nil {
		t.Fatal(err)
	}
	changed, err := d.Upsert(NewStatement("AKIA1", "u1", "b", ActionsReadWrite))
	if err != nil || changed {
		t.Fatalf("reordered actions reported as a change (changed=%v, err=%v)", changed, err)
	}
	changed, _ = d.Upsert(NewStatement("AKIA1", "u1", "b", ActionsReadOnly))
	if !changed {
		t.Fatalf("a different action set must be a change")
	}
}

func TestPruneUnknownPrincipals(t *testing.T) {
	in := `{"Statement":[
		{"Sid":"cosiAKIA1","Effect":"Allow","Principal":{"DDN":["live"]},"Action":["s3:GetObject"],"Resource":"b"},
		{"Sid":"bsqaiAKIA2","Effect":"Allow","Principal":{"DDN":["gone"]},"Action":["s3:GetObject"],"Resource":"b"},
		{"Sid":"Shared","Effect":"Allow","Principal":{"DDN":["live","gone2"]},"Action":["s3:GetObject"],"Resource":"b","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}},
		{"Sid":"Anyone","Effect":"Allow","Principal":{"DDN":"*"},"Action":["s3:GetObject"],"Resource":"b"},
		{"Sid":"Single","Effect":"Allow","Principal":{"DDN":"gone3"},"Action":["s3:GetObject"],"Resource":"b"}]}`
	d, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	dropped, err := d.PruneUnknownPrincipals(func(u string) bool { return u == "live" })
	if err != nil {
		t.Fatal(err)
	}
	want := []Pruned{{"bsqaiAKIA2", "gone"}, {"Shared", "gone2"}, {"Single", "gone3"}}
	if len(dropped) != len(want) {
		t.Fatalf("dropped = %+v, want %+v", dropped, want)
	}
	for i := range want {
		if dropped[i] != want[i] {
			t.Fatalf("dropped = %+v, want %+v", dropped, want)
		}
	}
	st := statements(t, d)
	if len(st) != 3 || st[0]["Sid"] != "cosiAKIA1" || st[1]["Sid"] != "Shared" || st[2]["Sid"] != "Anyone" {
		t.Fatalf("statements = %v", st)
	}
	shared := st[1]
	if p := shared["Principal"].(map[string]any)["DDN"].([]any); len(p) != 1 || p[0] != "live" {
		t.Fatalf("Shared principals = %v", p)
	}
	if shared["Condition"] == nil || shared["Effect"] != "Allow" {
		t.Fatalf("Shared lost its other fields: %v", shared)
	}
}

func TestPruneUnknownPrincipalsNoChange(t *testing.T) {
	in := `{"Statement":[{"Sid":"cosiAKIA1","Effect":"Allow","Principal":{"DDN":["live"]},"Action":["s3:GetObject"],"Resource":"b"}]}`
	d, _ := Parse([]byte(in))
	dropped, err := d.PruneUnknownPrincipals(func(string) bool { return true })
	if err != nil || len(dropped) != 0 || d.Empty() {
		t.Fatalf("dropped = %v, err = %v", dropped, err)
	}
}

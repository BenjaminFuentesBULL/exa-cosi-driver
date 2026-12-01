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

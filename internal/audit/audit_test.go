package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/startvibecoding/mothx-runner/internal/model"
)

func TestEnvKeysNeverIncludesValues(t *testing.T) {
	env := []string{"PATH=/usr/bin", "SECRET=token", "EMPTY=", "malformed", "=novalue"}
	keys := EnvKeys(env)

	want := []string{"PATH", "SECRET", "EMPTY"}
	if len(keys) != len(want) {
		t.Fatalf("keys = %v, want %v", keys, want)
	}
	for i, key := range want {
		if keys[i] != key {
			t.Fatalf("keys = %v, want %v", keys, want)
		}
	}
	for _, key := range keys {
		if strings.Contains(key, "token") {
			t.Fatalf("a value leaked into the key list: %q", key)
		}
	}
}

func TestJSONLWritesOneObjectPerLine(t *testing.T) {
	var buf bytes.Buffer
	sink := NewJSONL(&buf)

	sink.Record(Record{Time: time.Unix(0, 0).UTC(), TaskID: "t1", Command: "echo hi", Backend: "bwrap", Mode: model.ModeStandard, Network: model.NetworkNotIsolated})
	sink.Record(Record{Time: time.Unix(1, 0).UTC(), TaskID: "t2", Command: "echo bye", Backend: "none", Mode: model.ModeNone, Network: model.NetworkNotIsolated})

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("wrote %d lines, want 2", len(lines))
	}
	for i, line := range lines {
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("line %d is not valid JSON: %v", i, err)
		}
		if rec.TaskID == "" || rec.Backend == "" {
			t.Fatalf("line %d lost fields: %+v", i, rec)
		}
	}
}

func TestFuncAuditor(t *testing.T) {
	var got Record
	var sink Auditor = Func(func(rec Record) { got = rec })
	sink.Record(Record{Command: "echo hi"})

	if got.Command != "echo hi" {
		t.Fatalf("record = %+v", got)
	}
}

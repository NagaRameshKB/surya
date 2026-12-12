package audit_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func TestExportAndOfflineVerify(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	appendN(t, db, principalCtx(tid, envs["dev"]), 3)
	ctx := context.Background()

	dbHead, n, err := audit.VerifyDB(ctx, db.Auditor, tid, nil)
	if err != nil || n != 3 {
		t.Fatalf("VerifyDB: %v %d %v", dbHead, n, err)
	}
	var buf bytes.Buffer
	if n, err := audit.ExportJSONL(ctx, db.Auditor, tid, &buf); err != nil || n != 3 {
		t.Fatalf("export: %d %v", n, err)
	}
	export := buf.String()
	h, n, err := audit.VerifyJSONL(strings.NewReader(export), tid, &dbHead)
	if err != nil || n != 3 || h != dbHead {
		t.Fatalf("offline verify: %v %d %v", h, n, err)
	}
	for name, doc := range map[string]string{
		"garbage line":  export + "{oops\n",
		"edited record": strings.Replace(export, `"test.event"`, `"test.evil"`, 1),
	} {
		if _, _, err := audit.VerifyJSONL(strings.NewReader(doc), tid, nil); !errors.Is(err, audit.ErrTampered) {
			t.Errorf("%s: %v", name, err)
		}
	}
	lines := strings.SplitAfter(export, "\n")
	if _, _, err := audit.VerifyJSONL(strings.NewReader(lines[0]), tid, &dbHead); !errors.Is(err, audit.ErrTampered) {
		t.Errorf("truncated export with anchor: %v", err)
	}
	if _, _, err := audit.VerifyDB(ctx, db.Auditor, tid, &audit.Head{Seq: 2, Hash: strings.Repeat("0", 64)}); !errors.Is(err, audit.ErrTampered) {
		t.Errorf("wrong anchor hash: %v", err)
	}
	if _, _, err := audit.VerifyDB(ctx, db.Auditor, "bad", nil); err == nil {
		t.Error("bad tenant id must fail")
	}
	if _, err := audit.ExportJSONL(ctx, db.Auditor, "bad", &buf); err == nil {
		t.Error("bad tenant id must fail export")
	}
}

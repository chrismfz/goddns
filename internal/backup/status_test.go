package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStatusRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := ReadStatus(dir); ok || err != nil {
		t.Fatalf("none yet: %v %v", ok, err)
	}
	when := time.Date(2026, 12, 7, 0, 32, 10, 0, time.UTC)
	if err := WriteStatus(dir, Status{Time: when, OK: true, Path: "/b/goddns-1.tar.gz", Files: 77, Bytes: 38646}); err != nil {
		t.Fatal(err)
	}
	st, ok, err := ReadStatus(dir)
	if err != nil || !ok || !st.OK || st.Files != 77 || !st.Time.Equal(when) {
		t.Fatalf("%+v %v %v", st, ok, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, StatusFile)); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if err := WriteStatus(dir, Status{Time: when, Error: "dest: no space left"}); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := ReadStatus(dir); st.OK || st.Error == "" {
		t.Fatalf("failure not recorded: %+v", st)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".last-backup-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

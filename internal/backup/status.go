package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// StatusFile is where `goddns backup` leaves the outcome of its last run, in
// goddns's state directory, so the daemon can show it: the archives
// themselves go somewhere the daemon can't read (an NFS share, root-only).
const StatusFile = "last-backup.json"

// Status is the outcome of the last backup run.
type Status struct {
	Time  time.Time `json:"time"`
	OK    bool      `json:"ok"` // written AND verified against its MANIFEST
	Path  string    `json:"path,omitempty"`
	Files int       `json:"files,omitempty"`
	Bytes int64     `json:"bytes,omitempty"`
	Error string    `json:"error,omitempty"`
}

// WriteStatus replaces dir/StatusFile atomically (0644: the daemon reads it).
func WriteStatus(dir string, st Status) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".last-backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, StatusFile))
}

// ReadStatus reads dir/StatusFile; ok is false when there is none yet.
func ReadStatus(dir string) (st Status, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(dir, StatusFile))
	if errors.Is(err, os.ErrNotExist) {
		return Status{}, false, nil
	}
	if err != nil {
		return Status{}, false, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return Status{}, false, err
	}
	return st, true, nil
}

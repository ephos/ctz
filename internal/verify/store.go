package verify

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"ctz/internal/model"
)

// Entry is one recorded sign-off.
type Entry struct {
	Status   string `json:"status"`
	Evidence string `json:"evidence"`
	Date     string `json:"date"`
}

// Store holds sign-offs by target and check, and persists them to a file so
// they carry over to later scans.
type Store struct {
	path    string
	Targets map[string]map[string]Entry `json:"targets"`
}

// DefaultPath is the sign-off file in the user's configuration directory, or
// "" when that directory is unknown.
func DefaultPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "ctz", "verified.json")
}

// OpenStore loads the store at path. A missing file gives an empty store; an empty
// path gives a store that is never written.
func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, Targets: map[string]map[string]Entry{}}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return s, err
	}
	if s.Targets == nil {
		s.Targets = map[string]map[string]Entry{}
	}
	return s, nil
}

// Path is where the store is saved.
func (s *Store) Path() string { return s.path }

// Set records a sign-off for one item and saves the store. An empty status
// removes the sign-off.
func (s *Store) Set(target string, it Item, status string) error {
	if status == "" {
		delete(s.Targets[target], it.Check)
		if len(s.Targets[target]) == 0 {
			delete(s.Targets, target)
		}
		return s.save()
	}
	if s.Targets[target] == nil {
		s.Targets[target] = map[string]Entry{}
	}
	s.Targets[target][it.Check] = Entry{Status: status, Evidence: it.Evidence, Date: time.Now().Format("2006-01-02")}
	return s.save()
}

func (s *Store) save() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Apply sets r.Verification from the store. A sign-off counts only while the
// scan still sees the evidence it was given for: a changed version or
// assessment puts the item back to unverified.
func (s *Store) Apply(r *model.TargetResult) {
	r.Verification = nil
	if s == nil {
		return
	}
	for _, it := range Items(*r) {
		if e, ok := s.Targets[r.Target][it.Check]; ok && e.Evidence == it.Evidence {
			r.Verification = append(r.Verification, model.Verification{
				Check: it.Check, Status: e.Status, Evidence: e.Evidence, Date: e.Date,
			})
		}
	}
}

// ApplyAll applies the store to every target of out.
func (s *Store) ApplyAll(out *model.Output) {
	if out == nil {
		return
	}
	for i := range out.Results {
		s.Apply(&out.Results[i])
	}
}

package checkpoint

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctz/internal/model"
)

var opts = map[string]string{"zones": "example.com", "ports": "80,443"}

func target(name string) Target {
	return Target{
		Target: name, Zone: "example.com", Keep: true, URLs: []string{"https://" + name},
		Result: model.TargetResult{Target: name, IPAddress: "192.0.2.1", Resolved: true, Connected: true, Ports: []int{443}},
		Hints:  []model.Hint{{Target: name, Category: "tls", SeverityHint: "low"}},
	}
}

func TestResumeRestoresZonesAndTargets(t *testing.T) {
	dir := t.TempDir()
	c, err := Open(dir, opts, Fresh)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SaveZone("example.com", []string{"a.example.com", "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveTarget(target("a.example.com")); err != nil {
		t.Fatal(err)
	}
	started := c.Started()
	c.Close()
	if st, err := os.Stat(Path(dir)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("checkpoint should be readable by the owner only: %v %v", st, err)
	}

	r, err := Open(dir, opts, Resume)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if z, ok := r.Zone("example.com"); !ok || len(z) != 2 {
		t.Errorf("zone = %v %v", z, ok)
	}
	got, ok := r.Target("a.example.com")
	if !ok || !got.Keep || got.Result.IPAddress != "192.0.2.1" || len(got.Result.Ports) != 1 || len(got.Hints) != 1 || got.URLs[0] != "https://a.example.com" || got.At == "" {
		t.Errorf("target = %+v %v", got, ok)
	}
	if _, ok := r.Target("example.com"); ok {
		t.Error("an unfinished target must not be restored")
	}
	if r.Restored() != 1 || !r.Started().Equal(started.Truncate(1e9)) {
		t.Errorf("restored=%d started=%v want %v", r.Restored(), r.Started(), started)
	}
	// What is finished after the resume is added to the same file.
	if err := r.SaveTarget(target("example.com")); err != nil {
		t.Fatal(err)
	}
	r.Close()
	again, err := Open(dir, opts, Resume)
	if err != nil || again.Restored() != 2 {
		t.Fatalf("restored = %d, %v", again.Restored(), err)
	}
	again.Close()
}

func TestHalfWrittenLastLineIsDropped(t *testing.T) {
	dir := t.TempDir()
	c, _ := Open(dir, opts, Fresh)
	c.SaveTarget(target("a.example.com"))
	c.Close()
	// A crash part-way through writing the next record.
	f, _ := os.OpenFile(Path(dir), os.O_WRONLY|os.O_APPEND, 0o600)
	f.WriteString(`{"target":{"target":"b.example.com","keep":tr`)
	f.Close()

	r, err := Open(dir, opts, Resume)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Target("b.example.com"); ok || r.Restored() != 1 {
		t.Errorf("the cut-off record must be ignored; restored=%d", r.Restored())
	}
	r.SaveTarget(target("c.example.com"))
	r.Close()
	again, err := Open(dir, opts, Resume)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if _, ok := again.Target("c.example.com"); !ok || again.Restored() != 2 {
		t.Errorf("a record written after the cut-off one was lost; restored=%d", again.Restored())
	}
	data, _ := os.ReadFile(Path(dir))
	if strings.Contains(string(data), "b.example.com") {
		t.Error("the cut-off record should have been removed from the file")
	}
}

func TestExistingCheckpointNeedsAChoice(t *testing.T) {
	dir := t.TempDir()
	c, _ := Open(dir, opts, Fresh)
	c.SaveTarget(target("a.example.com"))
	c.Close()

	_, err := Open(dir, opts, Fresh)
	var exists *ExistsError
	if !errors.As(err, &exists) || exists.Done != 1 || !strings.Contains(err.Error(), "--resume") {
		t.Fatalf("err = %v", err)
	}
	if r, _ := Open(dir, opts, Resume); r.Restored() != 1 {
		t.Error("refusing to start must leave the checkpoint intact")
	} else {
		r.Close()
	}

	_, err = Open(dir, map[string]string{"zones": "example.com", "ports": "22"}, Resume)
	var mismatch *MismatchError
	if !errors.As(err, &mismatch) || len(mismatch.Differs) != 1 || !strings.Contains(mismatch.Differs[0], `ports: checkpoint has "80,443", this run has "22"`) {
		t.Fatalf("err = %v", err)
	}

	fresh, err := Open(dir, opts, Restart)
	if err != nil || fresh.Restored() != 0 {
		t.Fatalf("restart: %v restored=%d", err, fresh.Restored())
	}
	if err := fresh.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Path(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Error("Remove should delete the file")
	}
	// Resume with nothing to resume starts a new scan.
	n, err := Open(dir, opts, Resume)
	if err != nil || n.Restored() != 0 {
		t.Fatalf("resume without a checkpoint: %v", err)
	}
	n.Close()
}

func TestCheckpointIsNotWrittenThroughASymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep me"), 0o600)
	if err := os.Symlink(victim, Path(dir)); err != nil {
		t.Skip(err)
	}
	for _, mode := range []Mode{Fresh, Resume} {
		if _, err := Open(dir, opts, mode); err == nil {
			t.Errorf("mode %d: a symlink in place of the checkpoint must be refused", mode)
		}
	}
	if data, _ := os.ReadFile(victim); string(data) != "keep me" {
		t.Errorf("the link's target was changed: %q", data)
	}
}

func TestNilFileRecordsNothing(t *testing.T) {
	var c *File
	if c.SaveZone("z", nil) != nil || c.SaveTarget(Target{}) != nil || c.Close() != nil || c.Remove() != nil || c.Path() != "" || c.Restored() != 0 {
		t.Error("a nil File must be a no-op")
	}
	if _, ok := c.Target("x"); ok {
		t.Error("nil File has no targets")
	}
}

func TestOneScanPerCheckpoint(t *testing.T) {
	dir := t.TempDir()
	c, err := Open(dir, opts, Fresh)
	if err != nil {
		t.Fatal(err)
	}
	c.SaveTarget(target("a.example.com"))
	var busy *BusyError
	for _, mode := range []Mode{Fresh, Resume, Restart} {
		if _, err := Open(dir, opts, mode); !errors.As(err, &busy) {
			t.Errorf("mode %d while a scan holds the checkpoint: err = %v", mode, err)
		}
	}
	c.Close()
	r, err := Open(dir, opts, Resume)
	if err != nil || r.Restored() != 1 {
		t.Fatalf("after the first scan ended: %v restored=%d (a refused start must not damage the file)", err, r.Restored())
	}
	r.Close()
}

func TestInspectAndDiscard(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := Inspect(dir); ok || err != nil {
		t.Errorf("no checkpoint: ok=%v err=%v", ok, err)
	}
	if err := Discard(dir); err != nil {
		t.Errorf("nothing to discard is not an error: %v", err)
	}
	c, err := Open(dir, opts, Fresh)
	if err != nil {
		t.Fatal(err)
	}
	c.SaveTarget(target("a.example.com"))
	var busy *BusyError
	if err := Discard(dir); !errors.As(err, &busy) {
		t.Errorf("a running scan's checkpoint must not be discarded: %v", err)
	}
	c.Close()
	info, ok, err := Inspect(dir)
	if err != nil || !ok || info.Done != 1 || info.Started.IsZero() || len(info.Zones) != 1 || info.Zones[0] != "example.com" {
		t.Errorf("info=%+v ok=%v err=%v", info, ok, err)
	}
	if err := Discard(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(Path(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("checkpoint still there: %v", err)
	}
}

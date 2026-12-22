// Package checkpoint records each finished target of a running scan in a file,
// so a scan that stops part-way can be resumed without repeating that work.
//
// The file holds one JSON value per line: a header naming the scan's options,
// then a line for each zone whose enumeration ended and a line for each target
// whose scan ended. Lines are only ever appended, and each is flushed to disk
// before the scan moves on, so a crash can cost at most the line being written.
package checkpoint

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ctz/internal/model"
)

// Filename is the checkpoint's name inside the output directory.
const Filename = "ctz-checkpoint.jsonl"

const (
	version = 1
	// maxBytes caps how much of a checkpoint Open will read.
	maxBytes = 1 << 30
	timeFmt  = time.RFC3339
)

// Mode says what Open does with a checkpoint that already exists.
type Mode int

const (
	// Fresh refuses to start when a checkpoint exists: see ExistsError.
	Fresh Mode = iota
	// Resume continues from it.
	Resume
	// Restart discards it.
	Restart
)

// Target is the outcome of one finished target.
type Target struct {
	Target string `json:"target"`
	Zone   string `json:"zone"`
	// Keep is false when the target was left out of the results.
	Keep   bool               `json:"keep"`
	Result model.TargetResult `json:"result"`
	URLs   []string           `json:"urls"`
	Hints  []model.Hint       `json:"hints"`
	At     string             `json:"at"`
}

type header struct {
	Version int               `json:"ctz_checkpoint"`
	Started string            `json:"started"`
	Options map[string]string `json:"options"`
}

type zone struct {
	Zone    string   `json:"zone"`
	Targets []string `json:"targets"`
}

// line is one line of the file; one field is set.
type line struct {
	Header *header `json:"header,omitempty"`
	// Config is the scan's full option set, kept so that a resume does not
	// need the options typed again. It is opaque to this package.
	Config json.RawMessage `json:"config,omitempty"`
	Zone   *zone           `json:"zone,omitempty"`
	Target *Target         `json:"target,omitempty"`
}

// ExistsError reports a checkpoint left by an unfinished scan.
type ExistsError struct {
	Path string
	Done int // targets finished in it
}

func (e *ExistsError) Error() string {
	return fmt.Sprintf("an unfinished scan left a checkpoint at %s (%d target(s) finished): use --resume to continue it or --restart to discard it", e.Path, e.Done)
}

// BusyError reports a checkpoint that another running scan holds.
type BusyError struct{ Path string }

func (e *BusyError) Error() string {
	return fmt.Sprintf("another ctz scan is running with the checkpoint at %s: wait for it or stop it first", e.Path)
}

// MismatchError reports a checkpoint made with other options.
type MismatchError struct {
	Path    string
	Differs []string // "name: checkpoint has X, this run has Y"
}

func (e *MismatchError) Error() string {
	return fmt.Sprintf("the checkpoint at %s was made with different options, so it cannot be resumed (%s): rerun with the original options, or discard it with --restart",
		e.Path, strings.Join(e.Differs, "; "))
}

// File is an open checkpoint. Its methods are safe for concurrent use, and all
// of them accept a nil *File, which records nothing.
type File struct {
	mu      sync.Mutex
	f       *os.File
	path    string
	started time.Time
	zones   map[string][]string
	targets map[string]Target
	config  json.RawMessage
}

// Path is where the checkpoint for an output directory lives.
func Path(dir string) string {
	if dir == "" {
		return "./" + Filename
	}
	return filepath.Join(strings.TrimRight(dir, "/"), Filename)
}

// Open starts or continues the checkpoint in dir. options names every setting
// that changes what a target's result contains; a checkpoint is resumed only
// when they all match.
func Open(dir string, options map[string]string, mode Mode) (*File, error) {
	path := Path(dir)
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	c := &File{path: path, started: time.Now(), zones: map[string][]string{}, targets: map[string]Target{}}

	st, err := os.Lstat(path)
	existed := err == nil
	flags := os.O_WRONLY | os.O_APPEND
	switch {
	case errors.Is(err, os.ErrNotExist):
		flags |= os.O_CREATE | os.O_EXCL
	case err != nil:
		return nil, err
	case !st.Mode().IsRegular():
		return nil, fmt.Errorf("checkpoint %s is not a regular file", path)
	}
	// The data is reconnaissance output: readable by the owner only.
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	// One scan per checkpoint: a second ctz on the same output directory would
	// repeat the first one's traffic and both would write to the same file.
	if err := lock(f); err != nil {
		f.Close()
		return nil, &BusyError{Path: path}
	}
	c.f = f
	fail := func(err error) (*File, error) {
		c.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fail(err)
	}
	if !existed {
		return c.begin(options)
	}
	if mode == Restart {
		return c.reset(options)
	}

	h, good, err := c.load()
	if err != nil {
		return fail(err)
	}
	if h == nil { // nothing usable in it, not even a header
		return c.reset(options)
	}
	if mode == Fresh {
		return fail(&ExistsError{Path: path, Done: len(c.targets)})
	}
	if h.Version != version {
		return fail(fmt.Errorf("checkpoint %s has format %d, this ctz writes format %d: discard it with --restart", path, h.Version, version))
	}
	if d := differences(h.Options, options); len(d) > 0 {
		return fail(&MismatchError{Path: path, Differs: d})
	}
	if t, err := time.Parse(timeFmt, h.Started); err == nil {
		c.started = t
	}
	// Drop a half-written last line, so the next record starts on its own line.
	if err := f.Truncate(good); err != nil {
		return fail(err)
	}
	return c, nil
}

// reset empties the file and what was loaded from it, then starts it anew.
func (c *File) reset(options map[string]string) (*File, error) {
	if err := c.f.Truncate(0); err != nil {
		c.Close()
		return nil, err
	}
	c.zones, c.targets, c.config = map[string][]string{}, map[string]Target{}, nil
	return c.begin(options)
}

// begin writes the header of a new checkpoint.
func (c *File) begin(options map[string]string) (*File, error) {
	if err := c.append(line{Header: &header{Version: version, Started: c.started.Format(timeFmt), Options: options}}); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// load reads the file into c. good is the offset just past the last complete,
// valid line; anything after it is a line cut short by a crash.
func (c *File) load() (h *header, good int64, err error) {
	f, err := os.Open(c.path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(io.LimitReader(f, maxBytes), 1<<20)
	for {
		raw, rerr := r.ReadBytes('\n')
		if rerr != nil { // no newline: the line was not finished
			break
		}
		var l line
		if json.Unmarshal(raw, &l) != nil {
			break
		}
		switch {
		case l.Header != nil && h == nil && good == 0:
			h = l.Header
		case h == nil:
			return nil, 0, nil // does not start with a header
		case l.Config != nil:
			c.config = l.Config
		case l.Zone != nil:
			c.zones[l.Zone.Zone] = l.Zone.Targets
		case l.Target != nil:
			c.targets[l.Target.Target] = *l.Target
		}
		good += int64(len(raw))
	}
	return h, good, nil
}

func differences(was, now map[string]string) []string {
	names := map[string]bool{}
	for k := range was {
		names[k] = true
	}
	for k := range now {
		names[k] = true
	}
	var out []string
	for k := range names {
		if was[k] != now[k] {
			out = append(out, fmt.Sprintf("%s: checkpoint has %q, this run has %q", k, was[k], now[k]))
		}
	}
	sort.Strings(out)
	return out
}

// append writes one line and flushes it to disk.
func (c *File) append(l line) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf) // one line, newline-terminated
	enc.SetEscapeHTML(false)
	if err := enc.Encode(l); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return errors.New("checkpoint is closed")
	}
	if _, err := c.f.Write(buf.Bytes()); err != nil {
		return err
	}
	return c.f.Sync()
}

// SaveConfig records the scan's options (JSON) for SavedConfig, unless the
// file already holds them.
func (c *File) SaveConfig(raw []byte) error {
	if c == nil || c.config != nil {
		return nil
	}
	c.config = raw
	return c.append(line{Config: raw})
}

// SavedConfig returns what the checkpoint in dir records about its scan's
// options: raw is the full option set given to SaveConfig (nil in a checkpoint
// that has none), and options is the set the checkpoint was opened with. ok is
// false when there is no usable checkpoint in dir.
func SavedConfig(dir string) (raw []byte, options map[string]string, ok bool, err error) {
	c, h, err := read(dir)
	if err != nil || h == nil {
		return nil, nil, false, err
	}
	return c.config, h.Options, true, nil
}

// Info describes an unfinished scan's checkpoint.
type Info struct {
	Path    string
	Started time.Time // zero when not recorded
	Zones   []string
	Done    int // targets finished in it
}

// Inspect describes the checkpoint in dir without changing it. ok is false
// when there is no usable checkpoint in dir.
func Inspect(dir string) (info Info, ok bool, err error) {
	c, h, err := read(dir)
	if err != nil || h == nil {
		return Info{}, false, err
	}
	info = Info{Path: c.path, Done: len(c.targets)}
	info.Started, _ = time.Parse(timeFmt, h.Started)
	if z := h.Options["zones"]; z != "" {
		info.Zones = strings.Split(z, ",")
	}
	return info, true, nil
}

// Discard deletes the checkpoint in dir, if there is one. It refuses with a
// BusyError while a running scan holds it.
func Discard(dir string) error {
	path := Path(dir)
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("checkpoint %s is not a regular file", path)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	c := &File{f: f, path: path}
	if err := lock(f); err != nil {
		c.Close()
		return &BusyError{Path: path}
	}
	return c.Remove()
}

// read loads the checkpoint in dir without opening it for a scan. The header
// is nil when there is no usable checkpoint.
func read(dir string) (*File, *header, error) {
	c := &File{path: Path(dir), zones: map[string][]string{}, targets: map[string]Target{}}
	st, err := os.Lstat(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("checkpoint %s is not a regular file", c.path)
	}
	h, _, err := c.load()
	return c, h, err
}

// SaveZone records the targets a zone's enumeration found.
func (c *File) SaveZone(name string, targets []string) error {
	if c == nil {
		return nil
	}
	return c.append(line{Zone: &zone{Zone: name, Targets: targets}})
}

// SaveTarget records a finished target.
func (c *File) SaveTarget(t Target) error {
	if c == nil {
		return nil
	}
	t.At = time.Now().Format(timeFmt)
	return c.append(line{Target: &t})
}

// Zone returns the targets recorded for a zone when the file was opened.
func (c *File) Zone(name string) ([]string, bool) {
	if c == nil {
		return nil, false
	}
	t, ok := c.zones[name]
	return t, ok
}

// Target returns the outcome recorded for a target when the file was opened.
func (c *File) Target(name string) (Target, bool) {
	if c == nil {
		return Target{}, false
	}
	t, ok := c.targets[name]
	return t, ok
}

// Restored is how many finished targets the file held when it was opened.
func (c *File) Restored() int {
	if c == nil {
		return 0
	}
	return len(c.targets)
}

// Started is when the scan this checkpoint belongs to first began.
func (c *File) Started() time.Time {
	if c == nil {
		return time.Time{}
	}
	return c.started
}

// Path is the file's location; empty for a nil File.
func (c *File) Path() string {
	if c == nil {
		return ""
	}
	return c.path
}

// Close stops recording and keeps the file, so the scan can be resumed.
func (c *File) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return nil
	}
	err := c.f.Close()
	c.f = nil
	return err
}

// Remove closes and deletes the file: the scan finished and its results are
// safe elsewhere.
func (c *File) Remove() error {
	if c == nil {
		return nil
	}
	// Delete before closing, while this scan still holds the file's lock.
	err := os.Remove(c.path)
	c.Close()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

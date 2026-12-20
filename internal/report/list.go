package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxListed    = 200      // most files List will look inside
	maxPeekBytes = 64 << 20 // larger files are left out of the list; Load still opens them
)

// Info describes a saved results file without holding its contents.
type Info struct {
	Path        string
	RunDatetime string
	Zones       []string
	Targets     int
	Severities  map[string]int // prioritization hints by severity
	Modified    time.Time
}

// List finds saved results in dirs and in their immediate subdirectories,
// most recently written first. Files that are not ctz results, and folders that
// cannot be read, are skipped.
func List(dirs ...string) []Info {
	type candidate struct {
		path string
		mod  time.Time
	}
	var found []candidate
	seen := map[string]bool{}
	var walk func(dir string, sub bool)
	walk = func(dir string, sub bool) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			path := filepath.Join(dir, e.Name())
			if e.IsDir() {
				if sub && !strings.HasPrefix(e.Name(), ".") {
					walk(path, false)
				}
				continue
			}
			if !strings.EqualFold(filepath.Ext(path), ".json") {
				continue
			}
			abs, err := filepath.Abs(path)
			if err != nil || seen[abs] {
				continue
			}
			seen[abs] = true
			// Stat follows links; anything but a regular file could block a read.
			if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Size() <= maxPeekBytes {
				found = append(found, candidate{path, st.ModTime()})
			}
		}
	}
	for _, d := range dirs {
		if d == "" {
			d = "."
		}
		walk(d, true)
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].mod.After(found[j].mod) })
	if len(found) > maxListed {
		found = found[:maxListed]
	}
	var out []Info
	for _, c := range found {
		if info, ok := peek(c.path); ok {
			info.Modified = c.mod
			out = append(out, info)
		}
	}
	return out
}

// peek reads only what the list shows from a results file.
func peek(path string) (Info, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Info{}, false
	}
	var doc struct {
		Domain      string     `json:"domain"`
		Domains     []string   `json:"domains"`
		RunDatetime string     `json:"run_datetime"`
		Results     []struct{} `json:"results"`
		Hints       []struct {
			Severity string `json:"severity_hint"`
		} `json:"prioritization_hints"`
		Meta struct {
			SchemaVersion string `json:"schema_version"`
		} `json:"tool_metadata"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.Meta.SchemaVersion == "" || doc.Results == nil {
		return Info{}, false
	}
	info := Info{Path: path, RunDatetime: doc.RunDatetime, Zones: doc.Domains, Targets: len(doc.Results), Severities: map[string]int{}}
	if len(info.Zones) == 0 && doc.Domain != "" {
		info.Zones = []string{doc.Domain}
	}
	for _, h := range doc.Hints {
		info.Severities[h.Severity]++
	}
	return info, true
}

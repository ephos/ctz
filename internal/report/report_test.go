package report

import (
	"testing"
	"time"

	"ctz/internal/model"
)

func TestFilenameIsISO8601(t *testing.T) {
	at := time.Date(2026, 12, 19, 17, 5, 12, 0, time.FixedZone("EST", -5*3600))
	if got := Filename(at); got != "connectivity-results-20261219T170512-0500.json" {
		t.Errorf("local = %s", got)
	}
	if got := Filename(at.UTC()); got != "connectivity-results-20261219T220512Z.json" {
		t.Errorf("UTC = %s", got)
	}
}

func TestSaveNeverReplacesAnEarlierScan(t *testing.T) {
	dir := t.TempDir()
	seen := map[string]bool{}
	for range 3 {
		path, err := Save(&model.Output{ToolMetadata: model.ToolMetadata{SchemaVersion: "2.0"}, Results: []model.TargetResult{}}, dir)
		if err != nil || seen[path] {
			t.Fatalf("path %s reused, or error: %v", path, err)
		}
		seen[path] = true
	}
	if got := List(dir); len(got) != 3 {
		t.Errorf("listed %d scans, want 3", len(got))
	}
}

package cmd

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"ctz/internal/checkpoint"
	"ctz/internal/config"
)

func TestRewriteLegacy(t *testing.T) {
	got := rewriteLegacy([]string{"-d", "example.com", "-oj", "-sv", "-he", "-zap", "-wl", "w.txt", "-p", "22,80"})
	want := []string{"-d", "example.com", "--outjson", "--service-version", "--http-evidence", "--zap", "--wordlist", "w.txt", "-p", "22,80"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	got = rewriteLegacy([]string{"--", "-oj"})
	if got[1] != "-oj" {
		t.Errorf("args after -- must be untouched: %v", got)
	}
}

func TestImpliedFlags(t *testing.T) {
	s := newScanCmd()
	if err := s.cmd.ParseFlags(rewriteLegacy([]string{"-d", "x.com", "-vwl", "w.txt", "--nse-scripts", "safe", "--zap-max-endpoints", "3", "--nuclei-severities", "high"})); err != nil {
		t.Fatal(err)
	}
	cfg := *s.cfg
	applyImplied(s.cmd, &cfg)
	if !cfg.Vhosts || !cfg.NSE || !cfg.Zap || !cfg.Nuclei {
		t.Errorf("implied flags not applied: %+v", cfg)
	}
}

func TestNewFlagsImplyTheirFeature(t *testing.T) {
	s := newScanCmd()
	if err := s.cmd.ParseFlags([]string{"-d", "x.com", "--node2shell", "--nuclei-headless"}); err != nil {
		t.Fatal(err)
	}
	cfg := *s.cfg
	applyImplied(s.cmd, &cfg)
	if !cfg.HTTPEvidence || !cfg.Nuclei {
		t.Errorf("implied features not applied: %+v", cfg)
	}
	s = newScanCmd()
	if err := s.cmd.ParseFlags([]string{"-d", "x.com", "--nemesiis"}); err != nil {
		t.Fatal(err)
	}
	cfg = *s.cfg
	applyImplied(s.cmd, &cfg)
	if !cfg.NemesIIS || !cfg.HTTPEvidence {
		t.Errorf("--nemesiis should turn HTTP evidence on: %+v", cfg)
	}
}

func TestResumeAloneUsesTheSavedOptions(t *testing.T) {
	dir := t.TempDir()
	saved := config.Default()
	saved.DomainsFile, saved.ServiceVersion, saved.HTTPEvidence, saved.OutJSON, saved.Concurrency = "/tmp/zones.txt", true, true, true, 4
	saved.IPInfoKey = "do-not-save"
	raw, err := json.Marshal(saved)
	if err != nil || strings.Contains(string(raw), "do-not-save") {
		t.Fatalf("the ipinfo key must never be serialized: %s %v", raw, err)
	}
	cp, err := checkpoint.Open(dir, map[string]string{"zones": "example.com"}, checkpoint.Fresh)
	if err != nil {
		t.Fatal(err)
	}
	cp.SaveConfig(raw)
	cp.Close()

	// --resume alone: everything comes from the checkpoint, except what is
	// given on this command line.
	s := newScanCmd()
	if err := s.cmd.ParseFlags([]string{"--resume", "--outdir", dir, "--concurrency", "8"}); err != nil {
		t.Fatal(err)
	}
	if err := s.restoreOptions(s.cmd); err != nil {
		t.Fatal(err)
	}
	c := s.cfg
	if c.DomainsFile != "/tmp/zones.txt" || !c.ServiceVersion || !c.HTTPEvidence || !c.OutJSON || !c.Resume || c.OutDir != dir || c.Concurrency != 8 {
		t.Errorf("restored config = %+v", *c)
	}

	// Options given with --resume replace the recorded ones; the rest are
	// still taken from the checkpoint.
	s = newScanCmd()
	s.cmd.ParseFlags([]string{"--resume", "--outdir", dir, "-d", "example.org"})
	if err := s.restoreOptions(s.cmd); err != nil || s.cfg.Domain != "example.org" || s.cfg.DomainsFile != "" || !s.cfg.ServiceVersion || !s.cfg.HTTPEvidence {
		t.Errorf("given options replace, others are restored: %v %+v", err, *s.cfg)
	}

	// A checkpoint from an earlier ctz records only the result-shaping
	// options: those are restored, and the zones file must be given.
	old := t.TempDir()
	oc, err := checkpoint.Open(old, map[string]string{"zones": "a.example.com,b.example.com", "ports": "80,443", "service_version": "true", "http_evidence": "true", "nemesiis": "true", "waf": "true", "vhosts": "true", "http_timeout": "7", "vhost_scheme": "https"}, checkpoint.Fresh)
	if err != nil {
		t.Fatal(err)
	}
	oc.Close()
	s = newScanCmd()
	s.cmd.ParseFlags([]string{"--resume", "--outdir", old})
	if err := s.restoreOptions(s.cmd); err == nil || !strings.Contains(err.Error(), "--domains-file") {
		t.Errorf("err = %v", err)
	}
	s = newScanCmd()
	s.cmd.ParseFlags([]string{"--resume", "--outdir", old, "--domains-file", "zones.txt"})
	if err := s.restoreOptions(s.cmd); err != nil {
		t.Fatal(err)
	}
	if c := s.cfg; c.DomainsFile != "zones.txt" || c.Ports != "80,443" || !c.ServiceVersion || !c.HTTPEvidence || !c.NemesIIS || !c.WAF || !c.Vhosts || c.Node2Shell || c.HTTPTimeout != 7 || !c.OutJSON || !c.Resume {
		t.Errorf("restored from an earlier checkpoint = %+v", *c)
	}

	// Nothing to resume: say so, and say what to give.
	s = newScanCmd()
	s.cmd.ParseFlags([]string{"--resume", "--outdir", t.TempDir()})
	if err := s.restoreOptions(s.cmd); err == nil || !strings.Contains(err.Error(), "nothing to resume") {
		t.Errorf("err = %v", err)
	}
}

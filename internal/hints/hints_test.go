package hints

import (
	"testing"

	"ctz/internal/model"
)

func TestSortedAndExposure(t *testing.T) {
	var c Collector
	c.Exposure("b.example.com", []int{3389, 22, 80})
	c.Exposure("a.example.com", []int{22})
	got := c.Sorted()
	if len(got) != 3 {
		t.Fatalf("want 3 hints, got %d", len(got))
	}
	if got[0].SeverityHint != "high" || got[1].Target != "a.example.com" || got[2].Target != "b.example.com" {
		t.Errorf("unexpected order: %+v", got)
	}
}

func TestNucleiAndZapThresholds(t *testing.T) {
	var c Collector
	p := "443"
	c.Nuclei([]model.NucleiFinding{
		{Severity: "info", Name: "x"},
		{Severity: "high", Name: "Bad", MatchedAt: "https://h", Port: &p},
	})
	c.Zap([]model.ZapAlert{{Risk: "Informational", Target: "t"}, {Risk: "Medium (High)", Target: "t", Alert: "A"}})
	got := c.Sorted()
	if len(got) != 2 {
		t.Fatalf("want 2 hints, got %d: %+v", len(got), got)
	}
	if got[0].Port == nil || *got[0].Port != 443 {
		t.Errorf("nuclei port not parsed: %+v", got[0])
	}
	if ZapSeverity("Medium (Medium)") != "medium" || ZapSeverity(nil) != "info" {
		t.Error("ZapSeverity mapping wrong")
	}
}

func TestTLS(t *testing.T) {
	var c Collector
	d := 5
	c.TLS("h", []model.TLSCertificate{
		{Ports: []int{443}, Expired: true},
		{Ports: []int{8443}, ExpiresSoon: true, DaysUntilExpiration: &d},
		{Ports: []int{9443}},
	})
	if got := c.Sorted(); len(got) != 2 {
		t.Errorf("want 2, got %d", len(got))
	}
}

func TestOptimizelyHints(t *testing.T) {
	for id, want := range map[string][2]string{
		"optimizely-static":              {"info", "inventory"},
		"optimizely-headless":            {"info", "inventory"},
		"optimizely-self-hosted":         {"info", "inventory"},
		"optimizely-static-indicators":   {"high", "nuclei"},
		"optimizely-headless-indicators": {"high", "nuclei"},
	} {
		var c Collector
		c.Nuclei([]model.NucleiFinding{{TemplateID: id, Severity: "info", MatchedAt: "https://h"}})
		got := c.Sorted()
		if len(got) != 1 || got[0].SeverityHint != want[0] || got[0].Category != want[1] {
			t.Errorf("%s: %+v", id, got)
		}
	}
}

func TestNode2ShellHint(t *testing.T) {
	for assessment, want := range map[string]int{"potentially_affected": 1, "patched_version_indicated": 0, "runtime_version_unknown": 0} {
		var c Collector
		c.HTTP(model.HTTPEndpoint{URL: "https://h", Port: 443, Node2Shell: &model.Node2Shell{Assessment: assessment}})
		if got := c.Sorted(); len(got) != want {
			t.Errorf("%s: %d hints, want %d", assessment, len(got), want)
		}
	}
}

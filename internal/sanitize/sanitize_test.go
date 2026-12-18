package sanitize

import (
	"testing"

	"ctz/internal/model"
)

func TestText(t *testing.T) {
	cases := map[string]string{
		"plain":                      "plain",
		"ok \x1b[2J\x1b]0;pwn\a red": "ok [2J]0;pwn red",
		"line1\nline2\tx\r":          "line1\nline2\tx",
		"c1 \u009b31m csi":           "c1 31m csi",
		"bidi \u202egnp.exe":         "bidi gnp.exe",
		"bad \xff utf8":              "bad  utf8",
		"unicode ünï ✓":              "unicode ünï ✓",
	}
	for in, want := range cases {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDeepCopiesAndCleans(t *testing.T) {
	title := "a\x1b[31mb"
	headers := model.NewOrdered[*string]()
	headers.Set("x-powered-by", model.Str("PHP\x1b[0m/8.2.1"))
	in := &model.Output{
		Domain: "example.com",
		Results: []model.TargetResult{{
			Target: "h.example.com",
			HTTP:   model.HTTPResult{Endpoints: []model.HTTPEndpoint{{Title: &title, Headers: headers}}},
			IPInfo: map[string]any{"org\x07": "AS1 \x1b]0;x\x07Org", "n": 1.5, "list": []any{"v\x1b"}},
			NSE:    []model.NSEEntry{{ScriptID: "http-title", Output: "l1\n\x1b[2Jl2"}},
		}},
	}
	out := Deep(in)
	r := out.Results[0]
	ep := r.HTTP.Endpoints[0]
	if *ep.Title != "a[31mb" {
		t.Errorf("title = %q", *ep.Title)
	}
	if v := *ep.Headers.Values["x-powered-by"]; v != "PHP[0m/8.2.1" {
		t.Errorf("header = %q", v)
	}
	if r.IPInfo["org"] != "AS1 ]0;xOrg" || r.IPInfo["n"] != 1.5 || r.IPInfo["list"].([]any)[0] != "v" {
		t.Errorf("ipinfo = %#v", r.IPInfo)
	}
	if r.NSE[0].Output != "l1\n[2Jl2" {
		t.Errorf("nse = %q", r.NSE[0].Output)
	}
	// The original must be untouched: it is what gets saved as JSON.
	if title != "a\x1b[31mb" || *in.Results[0].HTTP.Endpoints[0].Title != title || in.Results[0].NSE[0].Output != "l1\n\x1b[2Jl2" {
		t.Error("Deep modified its input")
	}
	if Deep((*model.Output)(nil)) != nil {
		t.Error("nil should stay nil")
	}
}

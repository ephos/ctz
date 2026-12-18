package httpev

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ctz/internal/model"
)

// Node2ShellCVE is the Node.js Brotli decoder flaw known as Node2Shell.
const Node2ShellCVE = "CVE-2026-111497"

// Node2Shell assessments.
const (
	NodeAffected     = "potentially_affected"
	NodeUnmapped     = "unsupported_or_unmapped_version"
	NodeUnknown      = "runtime_version_unknown"
	NodePatched      = "patched_version_indicated"
	NodeInconclusive = "inconclusive"
	NodeUnreachable  = "unreachable"
)

var (
	nodeBannerRe    = regexp.MustCompile(`(?i)\bnode(?:\.js|js)?[ /:v-]+(\d+)\.(\d+)\.(\d+)`)
	nodeFrameworkRe = regexp.MustCompile(`(?i)\b(?:node(?:\.js|js)?|express|koa|next\.js)\b`)
)

// nodeFixed maps a release line to the first version with the fix.
var nodeFixed = map[int][3]int{22: {22, 23, 4}, 24: {24, 22, 1}, 26: {26, 12, 1}}

// nodeBannerHeaders are the headers that can name the runtime. Others (such as
// a CSP listing "node.example.com") are not evidence of what the server runs.
var nodeBannerHeaders = []string{"x-powered-by", "x-node-version", "x-nodejs-version", "server"}

func versionLess(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func dotted(v [3]int) string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

// AssessNode2Shell is non-destructive banner triage for CVE-2026-111497.
// headers keys are lower-case; absent and empty headers are ignored.
func AssessNode2Shell(headers map[string]string) model.Node2Shell {
	res := model.Node2Shell{
		Checked: true, CVE: Node2ShellCVE, Assessment: NodeInconclusive, Evidence: []model.NodeEvidence{},
		Validation: "Verify installed runtime and vendor backports, and whether untrusted Brotli reaches a decoder. " +
			"Banners and framework indicators do not confirm exploitability.",
		Advisory: "https://nodejs.org/en/blog/vulnerability/october-2026-security-releases",
	}
	seen := map[string]bool{}
	for _, header := range nodeBannerHeaders {
		raw := strings.TrimSpace(headers[header])
		if raw == "" {
			continue
		}
		value := raw
		if header == "x-node-version" || header == "x-nodejs-version" {
			value = "Node.js/" + raw
		}
		matched := false
		for _, loc := range nodeBannerRe.FindAllStringSubmatchIndex(value, -1) {
			// Emulates Python's (?![\d.]) lookahead, which RE2 lacks.
			if end := loc[1]; end < len(value) && value[end] == '.' {
				continue
			}
			matched = true
			var v [3]int
			for i := range v {
				v[i], _ = strconv.Atoi(value[loc[2+2*i]:loc[3+2*i]])
			}
			ev := model.NodeEvidence{
				Header: header, Value: raw, DetectionMethod: "http_version_banner", Version: dotted(v),
				EndOfLife: v[0] < 22 || v[0] == 23 || v[0] == 25,
			}
			fixed, mapped := nodeFixed[v[0]]
			if mapped {
				s := dotted(fixed)
				ev.FixedVersion = &s
			}
			switch {
			case mapped && !versionLess(v, fixed):
				ev.Assessment = NodePatched
			case mapped || v[0] <= 25:
				ev.Assessment = NodeAffected
			default:
				ev.Assessment = NodeUnmapped
			}
			seen[ev.Assessment] = true
			res.Evidence = append(res.Evidence, ev)
		}
		if !matched && nodeFrameworkRe.MatchString(value) {
			seen[NodeUnknown] = true
			res.Evidence = append(res.Evidence, model.NodeEvidence{Header: header, Value: raw, Assessment: NodeUnknown})
		}
	}
	for _, a := range []string{NodeAffected, NodeUnmapped, NodeUnknown, NodePatched} {
		if seen[a] {
			res.Assessment = a
			break
		}
	}
	return res
}

// ScopedClient is Client, except that a redirect leaving the supplied domains
// is not followed; the redirect response itself is recorded instead.
func ScopedClient(timeout time.Duration, domains []string) *http.Client {
	c := Client(timeout)
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if (req.URL.Scheme != "http" && req.URL.Scheme != "https") || !inDomains(req.URL.Hostname(), domains) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return c
}

func inDomains(host string, domains []string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

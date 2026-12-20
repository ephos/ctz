// Package verify tracks the findings that a scan can only raise as "go and
// check this server" (banner-based PHP, Node.js and IIS results), and the
// operator's sign-off on each once it has been checked.
package verify

import (
	"strings"

	"ctz/internal/httpev"
	"ctz/internal/model"
)

// Checks that can need verification.
const (
	PHP        = "php"
	Node2Shell = "node2shell"
	NemesIIS   = "nemesiis"
)

// Sign-off statuses. The empty string means not verified yet.
const (
	Patched    = "patched"    // checked on the server: the fix is installed
	Vulnerable = "vulnerable" // checked on the server: the fix is missing
	Accepted   = "accepted"   // risk accepted, or not applicable
)

// Item is one finding on one target that needs checking on the server.
type Item struct {
	Check    string // PHP, Node2Shell or NemesIIS
	Label    string // short name for badges, e.g. "PHP 8.2.10"
	Evidence string // what the scan saw; a sign-off holds only while this is unchanged
	Detail   string // one line: why it is flagged
	HowTo    string // what to do on the server to settle it
}

// Items lists what needs verifying for one target, in a fixed order.
func Items(r model.TargetResult) []Item {
	var out []Item
	if it, ok := phpItem(r); ok {
		out = append(out, it)
	}
	if it, ok := nodeItem(r); ok {
		out = append(out, it)
	}
	if it, ok := iisItem(r); ok {
		out = append(out, it)
	}
	return out
}

func phpItem(r model.TargetResult) (Item, bool) {
	for _, e := range r.HTTP.Endpoints {
		if len(e.PHPCVEFindings) == 0 {
			continue
		}
		var cves []string
		for _, f := range e.PHPCVEFindings {
			cves = append(cves, f.CVE)
		}
		v := e.PHPCVEFindings[0].Version
		return Item{
			Check: PHP, Label: "PHP " + v,
			// Naming the CVEs reopens a sign-off when a later scan flags the
			// same version for something new.
			Evidence: "PHP " + v + " (" + strings.Join(cves, ", ") + ")",
			Detail:   "banner version is below the fix for " + strings.Join(cves, ", "),
			HowTo: "Run `php -v` on the server, then compare the installed package with your distribution's advisory for " +
				strings.Join(cves, " and ") + ". Fixed upstream in 8.2.36, 8.3.37, 8.4.28 and 8.5.13; " +
				"older branches need a vendor backport, which keeps the old version number.",
		}, true
	}
	return Item{}, false
}

func nodeItem(r model.TargetResult) (Item, bool) {
	version, found := "", false
	for _, e := range r.HTTP.Endpoints {
		if n := e.Node2Shell; n != nil && n.Assessment == httpev.NodeAffected {
			found = true
			for _, ev := range n.Evidence {
				if ev.Assessment == httpev.NodeAffected {
					version = ev.Version
					break
				}
			}
			break
		}
	}
	if !found {
		return Item{}, false
	}
	return Item{
		Check: Node2Shell, Label: "Node.js " + version, Evidence: "Node.js " + version,
		Detail: "banner version is below the fix for " + httpev.Node2ShellCVE,
		HowTo: "Run `node --version` on the server. Fixed in 22.23.4, 24.22.1 and 26.12.1; " +
			"other release lines are end-of-life and need an upgrade.",
	}, true
}

func iisItem(r model.TargetResult) (Item, bool) {
	rank := map[string]int{httpev.IISHTTPSys: 1, httpev.IISDetected: 2, httpev.IISAspNet: 3}
	names := map[string]string{httpev.IISHTTPSys: "HTTP.sys", httpev.IISDetected: "IIS", httpev.IISAspNet: "ASP.NET"}
	worst, legacy := "", false
	for _, e := range r.HTTP.Endpoints {
		if n := e.NemesIIS; n != nil {
			legacy = legacy || n.LegacyServer
			if rank[n.Assessment] > rank[worst] {
				worst = n.Assessment
			}
		}
	}
	if worst == "" {
		return Item{}, false
	}
	it := Item{
		Check: NemesIIS, Label: names[worst], Evidence: worst,
		Detail: names[worst] + " found; the scan cannot tell whether " + httpev.NemesIISCVE + " is patched",
		HowTo: "On the server, open Settings > Windows Update > Update history and confirm the December 8, 2026 " +
			".NET Framework security update and the December 10, 2026 out-of-band Windows update are installed, " +
			"and that the server was restarted afterwards.",
	}
	if legacy {
		it.Evidence += " (legacy)"
		it.Detail += "; the server is older than Windows Server 2016 and may have no fix"
	}
	return it, true
}

// Status returns the sign-off recorded on r for check, or "".
func Status(r model.TargetResult, check string) string {
	for _, v := range r.Verification {
		if v.Check == check {
			return v.Status
		}
	}
	return ""
}

// Open reports whether an item still needs attention: it has not been signed
// off, or it was confirmed vulnerable.
func Open(r model.TargetResult, it Item) bool {
	s := Status(r, it.Check)
	return s == "" || s == Vulnerable
}

// OpenCount is the number of open items on r.
func OpenCount(r model.TargetResult) int {
	n := 0
	for _, it := range Items(r) {
		if Open(r, it) {
			n++
		}
	}
	return n
}

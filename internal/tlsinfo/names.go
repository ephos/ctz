package tlsinfo

import (
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"

	"ctz/internal/model"
)

// internalSuffixes are endings that do not exist in public DNS.
var internalSuffixes = []string{
	"local", "localdomain", "localhost", "internal", "intranet", "intra", "corp", "lan", "home", "private", "test", "invalid", "home.arpa",
}

// Under reports whether name is root or below it. Both are lower-case.
func Under(name, root string) bool {
	return name == root || strings.HasSuffix(name, "."+root)
}

// registrable is the domain someone registered to own name: example.co.uk for
// www.example.co.uk.
func registrable(name string) string {
	if d, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return d
	}
	return name
}

func internalName(name string) bool {
	if !strings.Contains(name, ".") {
		return true
	}
	for _, s := range internalSuffixes {
		if Under(name, s) {
			return true
		}
	}
	return false
}

// AssessNames returns the names on c that do not fit host, which was scanned
// as part of zones. Names under a zone, or under host's own registered domain,
// fit. It says nothing about why a name is there: certificates shared by a CDN
// or hosting provider routinely list other customers.
func AssessNames(host string, zones []string, c model.TLSCertificate) []model.SANFinding {
	host = strings.ToLower(host)
	own := registrable(host)
	ownLabel, _, _ := strings.Cut(own, ".")
	var out []model.SANFinding
	seen := map[string]bool{}
	add := func(name, kind string) {
		if !seen[name] {
			seen[name] = true
			out = append(out, model.SANFinding{Name: name, Kind: kind})
		}
	}
name:
	for _, san := range c.SubjectAlternativeNames {
		san = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(san)), ".")
		name := strings.TrimPrefix(san, "*.")
		if name == "" {
			continue
		}
		for _, z := range zones {
			if Under(name, z) {
				continue name
			}
		}
		if Under(name, own) {
			continue
		}
		if internalName(name) {
			add(san, model.SANInternal)
			continue
		}
		if label, _, _ := strings.Cut(registrable(name), "."); label == ownLabel {
			add(san, model.SANSibling)
			continue
		}
		add(san, model.SANUnrelated)
	}
	for _, s := range c.SubjectAlternativeIPs {
		if ip := net.ParseIP(s); ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			add(s, model.SANInternal)
		}
	}
	return out
}

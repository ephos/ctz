// Package hints builds advisory prioritization hints.
package hints

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"ctz/internal/model"
)

type exposure struct {
	category, reason, severity string
}

var serviceExposure = map[int]exposure{
	22:    {"ssh", "External SSH service is reachable.", "medium"},
	445:   {"smb", "External SMB service is reachable.", "high"},
	3389:  {"rdp", "External RDP service is reachable.", "high"},
	5985:  {"winrm", "External WinRM service is reachable.", "high"},
	5986:  {"winrm", "External WinRM over TLS service is reachable.", "high"},
	1433:  {"database", "External Microsoft SQL Server service is reachable.", "high"},
	1521:  {"database", "External Oracle database service is reachable.", "high"},
	1723:  {"vpn", "External PPTP VPN service is reachable.", "high"},
	2379:  {"etcd", "External etcd service is reachable.", "high"},
	2380:  {"etcd", "External etcd peer service is reachable.", "high"},
	3306:  {"database", "External MySQL service is reachable.", "high"},
	5432:  {"database", "External PostgreSQL service is reachable.", "high"},
	5672:  {"messaging", "External AMQP/RabbitMQ service is reachable.", "medium"},
	6379:  {"redis", "External Redis service is reachable.", "high"},
	6443:  {"kubernetes", "External Kubernetes API service is reachable.", "high"},
	9200:  {"search", "External Elasticsearch service is reachable.", "high"},
	10250: {"kubernetes", "External kubelet service is reachable.", "high"},
	27017: {"database", "External MongoDB service is reachable.", "high"},
}

// Collector accumulates hints during a run.
type Collector struct {
	mu    sync.Mutex
	hints []model.Hint
}

// Add appends a hint.
func (c *Collector) Add(h model.Hint) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hints = append(c.hints, h)
}

// Merge appends hints collected elsewhere, such as for one target.
func (c *Collector) Merge(hs []model.Hint) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hints = append(c.hints, hs...)
}

// All returns a copy of the hints in the order they were added.
func (c *Collector) All() []model.Hint {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]model.Hint{}, c.hints...)
}

func intp(i int) *int { return &i }

// Exposure adds hints for externally reachable administrative services.
func (c *Collector) Exposure(target string, openPorts []int) {
	for _, p := range openPorts {
		e, ok := serviceExposure[p]
		if !ok {
			continue
		}
		c.Add(model.Hint{
			Target: target, Port: intp(p), SeverityHint: e.severity, Category: e.category, Reason: e.reason,
			Validation: "Manually confirm expected exposure, authentication, network controls, and business justification.",
		})
	}
}

var vpnExposure = map[int]exposure{
	500:  {"vpn", "External IKE/IPsec service responded.", "info"},
	1701: {"vpn", "External L2TP service responded outside IPsec.", "medium"},
	4500: {"vpn", "External IPsec NAT-T service responded.", "info"},
}

// VPN adds hints for VPN services that replied over UDP. A port that did not
// reply ("open|filtered") is not evidence of a service.
func (c *Collector) VPN(target string, vpn model.VPNResult) {
	for _, p := range vpn.Open() {
		e, ok := vpnExposure[p.Port]
		if !ok {
			continue
		}
		c.Add(model.Hint{
			Target: target, Port: intp(p.Port), SeverityHint: e.severity, Category: e.category, Reason: e.reason,
			Validation: "Confirm the VPN endpoint is expected and review its protocol, authentication, and encryption settings.",
			Evidence:   map[string]any{"protocol": "udp", "service": p.VPNService, "state": p.State, "reason": p.Reason},
		})
	}
}

// ServiceVersion adds info hints for observed product/version evidence.
func (c *Collector) ServiceVersion(target string, services []model.Service) {
	for _, s := range services {
		if s.Product == nil || s.Version == nil || *s.Product == "" || *s.Version == "" {
			continue
		}
		c.Add(model.Hint{
			Target: target, Port: intp(s.Port), SeverityHint: "info", Category: "service-version",
			Reason:     fmt.Sprintf("Service version evidence observed for %s %s; patch status requires validation.", *s.Product, *s.Version),
			Validation: "Confirm the detected version, vendor support status, and compensating controls before assigning risk.",
			Evidence:   map[string]any{"service": s.Name, "product": *s.Product, "version": *s.Version},
		})
	}
}

// TLS adds hints for expired or soon-to-expire certificates.
func (c *Collector) TLS(target string, certs []model.TLSCertificate) {
	for _, cert := range certs {
		var first *int
		if len(cert.Ports) > 0 {
			first = intp(cert.Ports[0])
		}
		switch {
		case cert.Expired:
			c.Add(model.Hint{
				Target: target, Port: first, SeverityHint: "medium", Category: "tls",
				Reason:     "A TLS certificate appears expired.",
				Validation: "Confirm certificate status and service ownership.",
				Evidence:   map[string]any{"expiration": cert.Expiration, "thumbprint": cert.Thumbprint, "ports": cert.Ports},
			})
		case cert.ExpiresSoon:
			c.Add(model.Hint{
				Target: target, Port: first, SeverityHint: "low", Category: "tls",
				Reason:     "A TLS certificate appears to expire within 30 days.",
				Validation: "Confirm renewal status and operational impact.",
				Evidence: map[string]any{
					"expiration": cert.Expiration, "days_until_expiration": cert.DaysUntilExpiration,
					"thumbprint": cert.Thumbprint, "ports": cert.Ports,
				},
			})
		}
	}
}

// CertificateNames adds hints for certificate names that do not fit the target.
func (c *Collector) CertificateNames(target string, certs []model.TLSCertificate) {
	for _, cert := range certs {
		names, foreign := map[string][]string{}, map[string]bool{}
		for _, f := range cert.SANFindings {
			names[f.Kind] = append(names[f.Kind], f.Name)
			foreign[f.Name] = f.Kind != model.SANSibling
		}
		add := func(kind, sev, reason, validation string) {
			h := model.Hint{
				Target: target, SeverityHint: sev, Category: "Certificate Names", Reason: reason, Validation: validation,
				Evidence: map[string]any{"names": names[kind], "kind": kind, "thumbprint": cert.Thumbprint, "ports": cert.Ports},
			}
			if len(cert.Ports) > 0 {
				h.Port = intp(cert.Ports[0])
			}
			c.Add(h)
		}
		if l := names[model.SANUnrelated]; len(l) > 0 {
			own := false // does any name belong to the target's organization?
			for _, n := range cert.SubjectAlternativeNames {
				own = own || !foreign[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")]
			}
			const check = "Confirm who controls the host and certificate. Shared CDN or hosting certificates are a common cause; a stale DNS record pointing at someone else's server is another. These names were not scanned."
			if own {
				add(model.SANUnrelated, "low", "Certificate also lists unrelated domains: "+someNames(l)+".", check)
			} else {
				add(model.SANUnrelated, "medium", "Certificate is for other domains only, none related to this target: "+someNames(l)+".", check)
			}
		}
		if l := names[model.SANInternal]; len(l) > 0 {
			add(model.SANInternal, "low", "Certificate discloses internal names or addresses: "+someNames(l)+".",
				"Confirm whether the internal names are meant to be public and whether this service should be reachable externally.")
		}
		if l := names[model.SANSibling]; len(l) > 0 {
			add(model.SANSibling, "info", "Certificate lists the same name under other top-level domains: "+someNames(l)+".",
				"Confirm ownership; these domains were not scanned and may belong in scope.")
		}
	}
}

// someNames lists the first few names and counts the rest.
func someNames(l []string) string {
	const most = 5
	if len(l) <= most {
		return strings.Join(l, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(l[:most], ", "), len(l)-most)
}

// HTTP adds NemesIIS, Node2Shell, PHP CVE and security-header hints for one endpoint.
func (c *Collector) HTTP(ep model.HTTPEndpoint) {
	if n := ep.NemesIIS; n != nil {
		what, sev := "", "high"
		switch n.Assessment {
		case "aspnet_framework_indicated":
			what = "Classic ASP.NET (.NET Framework) detected"
		case "iis_detected":
			what = "Microsoft IIS detected"
		case "http_sys_detected":
			what, sev = "Windows HTTP.sys detected, which may front IIS", "medium"
		}
		if what != "" {
			c.Add(model.Hint{
				Target: ep.URL, Port: intp(ep.Port), SeverityHint: sev, Category: "NemesIIS Exposure",
				Reason:     fmt.Sprintf("%s; verify the NemesIIS (%s) patch. Patch status is unknown.", what, n.CVE),
				Validation: n.Validation, Evidence: n,
			})
		}
	}
	if n := ep.Node2Shell; n != nil && n.Assessment == "potentially_affected" {
		c.Add(model.Hint{
			Target: ep.URL, Port: intp(ep.Port), SeverityHint: "high", Category: "Node2Shell Exposure",
			Reason:     fmt.Sprintf("Node.js version banner indicates potential %s exposure.", n.CVE),
			Validation: n.Validation, Evidence: n,
		})
	}
	for _, f := range ep.PHPCVEFindings {
		flaw := f.CVE
		if f.Name != "" {
			flaw = fmt.Sprintf("%s (%s)", f.Name, f.CVE)
		}
		c.Add(model.Hint{
			Target: ep.URL, Port: intp(ep.Port), SeverityHint: "high", Category: "PHP CVE Exposure",
			Reason:     fmt.Sprintf("PHP %s banner indicates potential %s exposure; requires validation.", f.Version, flaw),
			Validation: f.Validation, Evidence: f,
		})
	}
	for _, f := range ep.SecurityHeaderFindings {
		c.Add(model.Hint{
			Target: ep.URL, Port: intp(ep.Port), SeverityHint: f.SeverityHint, Category: "HTTP Security Headers",
			Reason:     fmt.Sprintf("%s on %s; requires validation.", f.Title, ep.URL),
			Validation: "Treat as a hardening opportunity and confirm application context before reporting.",
			Evidence:   f.Evidence,
		})
	}
}

// Optimizely template IDs: inventory findings say the product is in use,
// indicator findings match the November 2026 supply-chain incident.
var (
	inventoryTemplates = map[string]bool{"optimizely-static": true, "optimizely-headless": true, "optimizely-self-hosted": true}
	indicatorTemplates = map[string]bool{"optimizely-static-indicators": true, "optimizely-headless-indicators": true}
)

// Nuclei adds hints for medium+ nuclei findings, and for Optimizely inventory
// (info) and indicator (always high) findings.
func (c *Collector) Nuclei(findings []model.NucleiFinding) {
	for _, f := range findings {
		sev := strings.ToLower(fmt.Sprint(orEmpty(f.Severity)))
		id, _ := f.TemplateID.(string)
		inventory := inventoryTemplates[id]
		if indicatorTemplates[id] {
			sev = "high"
		}
		if !inventory && sev != "medium" && sev != "high" && sev != "critical" {
			continue
		}
		var port *int
		if f.Port != nil {
			var n int
			if _, err := fmt.Sscanf(*f.Port, "%d", &n); err == nil && isDigits(*f.Port) {
				port = &n
			}
		}
		title := firstNonEmpty(f.Name, f.TemplateID, "Nuclei finding")
		target := firstNonEmpty(f.MatchedAt, f.Host, "")
		h := model.Hint{
			Target: target, Port: port, SeverityHint: sev, Category: "nuclei",
			Reason:     fmt.Sprintf("Nuclei reported %s finding '%s'. Treat this as a hypothesis requiring validation.", sev, title),
			Validation: "Manually confirm exploitability, application context, and whether the finding is a false positive.",
			Evidence:   map[string]any{"template_id": f.TemplateID, "matched_at": f.MatchedAt},
		}
		if inventory {
			h.SeverityHint, h.Category = "info", "inventory"
			h.Reason = "Current Optimizely use detected; inventory hypothesis requiring validation."
			h.Validation = "Confirm current Optimizely deployment and ownership of any self-hosted script."
		}
		c.Add(h)
	}
}

// Zap adds hints for low+ ZAP alerts.
func (c *Collector) Zap(alerts []model.ZapAlert) {
	for _, a := range alerts {
		sev := ZapSeverity(a.Risk)
		if sev == "info" {
			continue
		}
		title := firstNonEmpty(a.Alert, a.Name, "ZAP passive alert")
		c.Add(model.Hint{
			Target: a.Target, SeverityHint: sev, Category: "zap",
			Reason:     fmt.Sprintf("OWASP ZAP baseline reported '%s'. Treat this as passive-scan evidence requiring validation.", title),
			Validation: "Manually confirm the affected URLs, application context, and whether the passive alert is a false positive.",
			Evidence:   map[string]any{"plugin_id": a.PluginID, "risk": a.Risk, "confidence": a.Confidence},
		})
	}
}

// ZapSeverity maps a ZAP risk string onto a severity hint.
func ZapSeverity(risk any) string {
	n := strings.ToLower(strings.TrimSpace(fmt.Sprint(orEmpty(risk))))
	switch {
	case strings.Contains(n, "high"):
		return "high"
	case strings.Contains(n, "medium"):
		return "medium"
	case strings.Contains(n, "low"):
		return "low"
	}
	return "info"
}

// Sorted returns the hints ordered by severity string, category, target, port.
func (c *Collector) Sorted() []model.Hint {
	c.mu.Lock()
	out := append([]model.Hint{}, c.hints...)
	c.mu.Unlock()
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.SeverityHint != b.SeverityHint {
			return a.SeverityHint < b.SeverityHint
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return portVal(a.Port) < portVal(b.Port)
	})
	return out
}

func portVal(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func orEmpty(v any) any {
	if v == nil {
		return ""
	}
	return v
}

func firstNonEmpty(vals ...any) string {
	for i, v := range vals {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
		if i == len(vals)-1 {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

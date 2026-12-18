package httpev

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"ctz/internal/model"
)

// NemesIISCVE is the ASP.NET (.NET Framework) code execution flaw NemesIIS.
const NemesIISCVE = "CVE-2026-142748"

// NemesIIS assessments. None of them says whether a server is patched.
const (
	IISAspNet       = "aspnet_framework_indicated"
	IISDetected     = "iis_detected"
	IISHTTPSys      = "http_sys_detected"
	IISInconclusive = "inconclusive"
	IISUnreachable  = "unreachable"
)

var (
	iisServerRe  = regexp.MustCompile(`(?i)\bMicrosoft[- ]IIS(?: httpd)?(?:[/ ](\d+)\.(\d+))?`)
	httpSysRe    = regexp.MustCompile(`(?i)\bMicrosoft[- ]HTTPAPI\b`)
	aspNetRe     = regexp.MustCompile(`(?i)\bASP\.NET\b`)
	viewStateRe  = regexp.MustCompile(`(?i)\bname=["']__VIEWSTATE["']`)
	frameworkVer = regexp.MustCompile(`^[1-4]\.\d`)
)

// AssessNemesIIS lists signs of IIS and classic ASP.NET on one endpoint. It is
// passive inventory: neither headers nor nmap reveal patch status. h and body
// are empty when the endpoint did not answer; product is nmap's
// "product version" for the port, if known.
func AssessNemesIIS(reachable bool, h http.Header, body []byte, product string) model.NemesIIS {
	res := model.NemesIIS{Assessment: IISUnreachable, Evidence: []model.IISEvidence{}}
	seen := map[string]bool{}
	add := func(assessment, source, value string) {
		seen[assessment] = true
		res.Evidence = append(res.Evidence, model.IISEvidence{Source: source, Value: value, Assessment: assessment})
	}
	server := func(source, v string) {
		if m := iisServerRe.FindStringSubmatch(v); m != nil {
			add(IISDetected, source, v)
			// IIS 10 is Server 2016 and later; 8.5 and older predate it.
			if major, err := strconv.Atoi(m[1]); err == nil && major < 10 {
				res.LegacyServer = true
			}
		} else if httpSysRe.MatchString(v) {
			add(IISHTTPSys, source, v)
		}
	}

	server("server", h.Get("Server"))
	server("nmap", strings.TrimSpace(product))
	if v := h.Get("X-Powered-By"); aspNetRe.MatchString(v) {
		add(IISDetected, "x-powered-by", v) // IIS also sends this for ASP.NET Core
	}
	if v := h.Get("X-AspNet-Version"); frameworkVer.MatchString(v) {
		add(IISAspNet, "x-aspnet-version", v)
	}
	if v := h.Get("X-AspNetMvc-Version"); v != "" {
		add(IISAspNet, "x-aspnetmvc-version", v)
	}
	for _, c := range (&http.Response{Header: h}).Cookies() {
		// Only the name is recorded: the value can be a live session.
		if n := strings.ToLower(c.Name); n == "asp.net_sessionid" || n == ".aspxauth" {
			add(IISAspNet, "cookie", c.Name)
		}
	}
	if viewStateRe.Match(body) {
		add(IISAspNet, "body", "__VIEWSTATE")
	}

	res.Checked = reachable || len(res.Evidence) > 0
	if !res.Checked {
		return res
	}
	res.CVE = NemesIISCVE
	res.Assessment = IISInconclusive
	for _, a := range []string{IISAspNet, IISDetected, IISHTTPSys} {
		if seen[a] {
			res.Assessment = a
			break
		}
	}
	res.Validation = "Patch status cannot be read remotely. On the host, confirm the December 8, 2026 .NET Framework update and the " +
		"December 10, 2026 out-of-band Windows update (CVE-2026-105519) are installed and the server was rebooted, then check for compromise."
	if res.LegacyServer {
		res.Validation += " This IIS version predates Windows Server 2016; a fix may not be available, so plan to isolate or replace it."
	}
	res.Advisory = "https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching"
	return res
}

package httpev

import (
	"strings"

	"ctz/internal/model"
)

// WebServer names the web server software, with its version when disclosed,
// behind a target's HTTP(S) ports. Each port contributes its Server header,
// or nmap's product and version when there is no header (HTTP evidence off,
// or the header hidden). Distinct values are joined with ", " in port order;
// nil means nothing identified one.
func WebServer(cands []Candidate, endpoints []model.HTTPEndpoint) *string {
	header := map[int]string{}
	for _, e := range endpoints {
		if e.Server != nil {
			header[e.Port] = strings.TrimSpace(*e.Server)
		}
	}
	var names []string
	seen := map[string]bool{}
	for _, c := range cands {
		name := header[c.Port]
		if name == "" {
			name = strings.TrimSpace(c.Product)
		}
		// "nginx/1.24.0" (header) and "nginx 1.24.0" (nmap) are the same thing.
		key := strings.ToLower(strings.ReplaceAll(name, "/", " "))
		if name == "" || seen[key] {
			continue
		}
		seen[key] = true
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil
	}
	s := strings.Join(names, ", ")
	return &s
}

package hints

import (
	"testing"

	"ctz/internal/model"
)

func TestCertificateNames(t *testing.T) {
	unrelated := model.SANFinding{Name: "other.org", Kind: model.SANUnrelated}
	for _, tc := range []struct {
		name string
		cert model.TLSCertificate
		sev  []string
	}{
		{"clean", model.TLSCertificate{SubjectAlternativeNames: []string{"a.example.com"}}, nil},
		{"shared", model.TLSCertificate{SubjectAlternativeNames: []string{"a.example.com", "Other.org"}, SANFindings: []model.SANFinding{unrelated}}, []string{"low"}},
		{"all foreign", model.TLSCertificate{SubjectAlternativeNames: []string{"Other.org"}, SANFindings: []model.SANFinding{unrelated}}, []string{"medium"}},
		{"internal and sibling", model.TLSCertificate{
			SubjectAlternativeNames: []string{"a.example.com", "dc.corp.local", "example.net"},
			SANFindings:             []model.SANFinding{{Name: "dc.corp.local", Kind: model.SANInternal}, {Name: "example.net", Kind: model.SANSibling}},
		}, []string{"low", "info"}},
	} {
		c := &Collector{}
		c.CertificateNames("a.example.com", []model.TLSCertificate{tc.cert})
		hs := c.All()
		if len(hs) != len(tc.sev) {
			t.Errorf("%s: %d hints, want %d: %+v", tc.name, len(hs), len(tc.sev), hs)
			continue
		}
		for i, h := range hs {
			if h.SeverityHint != tc.sev[i] {
				t.Errorf("%s: severity %s, want %s", tc.name, h.SeverityHint, tc.sev[i])
			}
		}
	}
}

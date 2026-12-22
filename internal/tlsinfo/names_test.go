package tlsinfo

import (
	"reflect"
	"testing"

	"ctz/internal/model"
)

func TestAssessNames(t *testing.T) {
	c := model.TLSCertificate{
		SubjectAlternativeNames: []string{
			"www.example.co.uk", "*.example.co.uk", // the target's own domain
			"api.zone.test",                        // another scanned zone, though .test looks internal
			"Shop.Other.co.uk", "shop.other.co.uk", // unrelated despite sharing .co.uk; listed once
			"example.com",      // same name, other suffix
			"*.unrelated.org",  // wildcards are assessed too
			"dc01.corp.local",  // internal
			"mailserver",       // single label
			"notexample.co.uk", // a suffix match must respect the dot
		},
		SubjectAlternativeIPs: []string{"10.1.2.3", "8.8.8.8"},
	}
	got := AssessNames("www.example.co.uk", []string{"example.co.uk", "zone.test"}, c)
	want := []model.SANFinding{
		{Name: "shop.other.co.uk", Kind: model.SANUnrelated},
		{Name: "example.com", Kind: model.SANSibling},
		{Name: "*.unrelated.org", Kind: model.SANUnrelated},
		{Name: "dc01.corp.local", Kind: model.SANInternal},
		{Name: "mailserver", Kind: model.SANInternal},
		{Name: "notexample.co.uk", Kind: model.SANUnrelated},
		{Name: "10.1.2.3", Kind: model.SANInternal},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

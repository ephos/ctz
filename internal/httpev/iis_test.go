package httpev

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAssessNemesIIS(t *testing.T) {
	for _, c := range []struct {
		name, header, value, body, product, want string
		legacy                                   bool
	}{
		{"iis 10", "Server", "Microsoft-IIS/10.0", "", "", IISDetected, false},
		{"iis 8.5", "Server", "Microsoft-IIS/8.5", "", "", IISDetected, true},
		{"nmap iis", "", "", "", "Microsoft IIS httpd 10.0", IISDetected, false},
		{"nmap iis 8.5", "", "", "", "Microsoft IIS httpd 8.5", IISDetected, true},
		{"http.sys", "Server", "Microsoft-HTTPAPI/2.0", "", "", IISHTTPSys, false},
		{"powered by", "X-Powered-By", "ASP.NET", "", "", IISDetected, false},
		{"framework version", "X-AspNet-Version", "4.0.30319", "", "", IISAspNet, false},
		{"mvc", "X-AspNetMvc-Version", "5.2", "", "", IISAspNet, false},
		{"session cookie", "Set-Cookie", "ASP.NET_SessionId=topsecret; path=/; HttpOnly", "", "", IISAspNet, false},
		{"forms auth cookie", "Set-Cookie", ".ASPXAUTH=topsecret; secure", "", "", IISAspNet, false},
		{"anonymous cookie", "Set-Cookie", ".ASPXANONYMOUS=topsecret; path=/", "", "", IISAspNet, false},
		{"web forms", "", "", `<input type="hidden" name="__VIEWSTATE" value="x">`, "", IISAspNet, false},
		{"core cookie", "Set-Cookie", ".AspNetCore.Session=x; path=/", "", "", IISInconclusive, false},
		{"kestrel", "Server", "Kestrel", "", "", IISInconclusive, false},
		{"nginx", "Server", "nginx/1.24.0", "", "nginx 1.24.0", IISInconclusive, false},
	} {
		h := http.Header{}
		if c.header != "" {
			h.Set(c.header, c.value)
		}
		got := AssessNemesIIS(true, h, []byte(c.body), c.product)
		if got.Assessment != c.want || got.LegacyServer != c.legacy || !got.Checked {
			t.Errorf("%s: %+v", c.name, got)
		}
		if b, _ := json.Marshal(got); strings.Contains(string(b), "topsecret") {
			t.Errorf("%s: cookie value leaked: %s", c.name, b)
		}
	}
	if got := AssessNemesIIS(false, nil, nil, ""); got.Checked || got.Assessment != IISUnreachable {
		t.Errorf("unreachable: %+v", got)
	}
	if got := AssessNemesIIS(false, nil, nil, "Microsoft IIS httpd 10.0"); !got.Checked || got.Assessment != IISDetected {
		t.Errorf("nmap evidence must survive a failed request: %+v", got)
	}
}

func TestSelectedHeadersRecordASPNetAndCookieNamesOnly(t *testing.T) {
	h := http.Header{}
	h.Set("X-AspNet-Version", "4.0.30319")
	h.Set("X-AspNetMvc-Version", "5.2")
	for _, c := range []string{"ASP.NET_SessionId=topsecret; path=/", ".ASPXAUTH=topsecret; secure", ".ASPXAUTH=topsecret", "topsecret; a=b"} {
		h.Add("Set-Cookie", c)
	}
	got := SelectedHeaderValues(h)
	for k, want := range map[string]string{
		"x-aspnet-version": "4.0.30319", "x-aspnetmvc-version": "5.2", "set-cookie-names": ".ASPXAUTH, ASP.NET_SessionId",
	} {
		if v := got.Values[k]; v == nil || *v != want {
			t.Errorf("%s = %v, want %q", k, v, want)
		}
	}
	if v, ok := SelectedHeaderValues(http.Header{}).Values["set-cookie-names"]; !ok || v != nil {
		t.Error("no cookies should be recorded as null")
	}
}

func TestFetchNemesIIS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-AspNet-Version", "4.0.30319")
	}))
	defer srv.Close()
	ep := Fetch(context.Background(), Client(2*time.Second), candidateFor(t, srv), Checks{NemesIIS: true})
	if ep.NemesIIS == nil || ep.NemesIIS.Assessment != IISAspNet || ep.Node2Shell != nil {
		t.Errorf("got %+v", ep)
	}
}

package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"ctz/internal/config"
	"ctz/internal/execx"
)

const vpnSample = `<nmaprun><host><ports>
<port protocol="udp" portid="4500"><state state="closed" reason="port-unreach"/></port>
<port protocol="udp" portid="1701"><state state="open|filtered" reason="no-response"/><service name="L2TP" conf="3"/></port>
<port protocol="udp" portid="500"><state state="open" reason="udp-response"/><service name="isakmp" conf="3"/></port>
</ports></host></nmaprun>`

func vpnConfig() *config.Config {
	cfg := config.Default()
	cfg.VPN = true
	return &cfg
}

func TestVPNDisabledDoesNotScan(t *testing.T) {
	var calls []string
	cfg := config.Default()
	res := VPN(context.Background(), nmapStub(vpnSample, &calls), &cfg, t.TempDir(), "vpn.example.com")
	if len(calls) != 0 || res.Checked {
		t.Errorf("calls = %v, result = %+v", calls, res)
	}
	if b, _ := json.Marshal(res); string(b) != `{"checked":false,"udp_ports":[],"errors":[]}` {
		t.Errorf("json = %s", b)
	}
}

func TestVPNKeepsUDPStates(t *testing.T) {
	var calls []string
	res := VPN(context.Background(), nmapStub(vpnSample, &calls), vpnConfig(), t.TempDir(), "vpn.example.com")
	if len(calls) != 1 || !strings.Contains(calls[0], "-sU") || !strings.Contains(calls[0], "-p 500,1701,4500") ||
		strings.Contains(calls[0], "--open") || !strings.HasSuffix(calls[0], "-- vpn.example.com") {
		t.Errorf("calls = %q", calls)
	}
	var got []string
	for _, p := range res.UDPPorts {
		got = append(got, p.VPNService+"/"+p.Protocol+" "+p.State+" "+*p.Reason)
	}
	want := "ike/udp open udp-response, l2tp/udp open|filtered no-response, ipsec-nat-t/udp closed port-unreach"
	if strings.Join(got, ", ") != want || len(res.Errors) != 0 || len(res.Open()) != 1 {
		t.Errorf("ports = %v errors = %v", got, res.Errors)
	}
	b, _ := json.Marshal(res.UDPPorts[0])
	for _, k := range []string{`"port":500`, `"name":"isakmp"`, `"vpn_service":"ike"`, `"reason":"udp-response"`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("%s missing from %s", k, b)
		}
	}
}

func TestVPNReportsFailures(t *testing.T) {
	var calls []string
	for want, exec := range map[string]execx.Runner{
		"no port results": nmapStub(`<nmaprun/>`, &calls),
		"cannot parse":    nmapStub(`broken`, &calls),
		"requires root privileges": func(context.Context, string, ...string) (execx.Result, error) {
			return execx.Result{ExitCode: 1, Stderr: "requires root privileges"}, nil
		},
	} {
		res := VPN(context.Background(), exec, vpnConfig(), t.TempDir(), "vpn.example.com")
		if !res.Checked || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], want) {
			t.Errorf("%s: %+v", want, res)
		}
	}
}

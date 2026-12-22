package scan

import (
	"context"
	"encoding/xml"
	"fmt"
	"sort"
	"strconv"

	"ctz/internal/config"
	"ctz/internal/execx"
	"ctz/internal/model"
)

// vpnServices names the VPN services probed over UDP.
var vpnServices = map[int]string{500: "ike", 1701: "l2tp", 4500: "ipsec-nat-t"}

const vpnPorts = "500,1701,4500"

// DefaultVPN is the result for a target whose VPN ports were not probed.
func DefaultVPN() model.VPNResult {
	return model.VPNResult{UDPPorts: []model.VPNPort{}, Errors: []string{}}
}

// vpnArgs has no --open: ports that did not reply are recorded too.
func vpnArgs(cfg *config.Config, xmlPath, hostname string, timeout int) []string {
	args := []string{"-sU", "-Pn", "--host-timeout", strconv.Itoa(timeout) + "s", "-p", vpnPorts, "-oX", xmlPath}
	if cfg.ServiceVersion {
		args = append(args, "-sV", "--version-light")
	}
	if cfg.NSE {
		args = append(args, "--script", cfg.NSEScripts, "--script-timeout", "30s")
	}
	return append(args, "--", hostname)
}

// VPN probes the VPN UDP ports of hostname when cfg.VPN is set. The result is
// kept apart from the TCP ports, which feed the TLS and HTTP checks.
func VPN(ctx context.Context, exec execx.Runner, cfg *config.Config, tmpDir, hostname string) model.VPNResult {
	res := DefaultVPN()
	if !cfg.VPN {
		return res
	}
	res.Checked = true
	fail := func(format string, a ...any) model.VPNResult {
		res.Errors = append(res.Errors, "nmap UDP scan: "+fmt.Sprintf(format, a...))
		return res
	}
	timeout := EffectiveTimeout(cfg)
	data, err := nmapXML(ctx, exec, tmpDir, timeout, func(xmlPath string) []string {
		return vpnArgs(cfg, xmlPath, hostname, timeout)
	})
	if err != nil {
		return fail("%v", err)
	}
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return fail("cannot parse nmap output: %v", err)
	}
	for _, h := range run.Hosts {
		for _, p := range h.Ports {
			id, err := strconv.Atoi(p.PortID)
			if err != nil || vpnServices[id] == "" || p.State.State == "" {
				continue
			}
			res.UDPPorts = append(res.UDPPorts, model.VPNPort{Service: p.service(id), VPNService: vpnServices[id], Reason: p.State.Reason})
		}
	}
	if len(res.UDPPorts) == 0 {
		return fail("no port results (host timeout after %ds?)", timeout)
	}
	sort.SliceStable(res.UDPPorts, func(i, j int) bool { return res.UDPPorts[i].Port < res.UDPPorts[j].Port })
	return res
}

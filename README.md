# ctz

`ctz` is a Go rewrite of `connectivity-test-zone.sh`. It enumerates DNS
subdomains for one or more zones, resolves each hostname, scans selected TCP
ports with `nmap`, collects TLS certificate metadata, and emits the same
JSON-first results (schema version 2.0) for authorized asset inventory and
security assessment evidence collection. It adds an interactive terminal UI.

Use only for authorized security testing, asset inventory, and network
administration. See [../DISCLAIMER.md](../DISCLAIMER.md).

## Build

```console
cd ctz
go build -o ctz .
```

## Dependencies

Everything the original script did in Python is built in. These external tools
are still executed when the matching feature is used: `subfinder` and `nmap`
(always), `dnsx` (`--wordlist`), `gobuster` (`--vhosts`), `wafw00f` (`--waf`),
`whois` (`--whois`), `nuclei` (`--nuclei`), Chromium or Google Chrome
(`--nuclei-headless`), and `docker` (`--zap`). See the
[top-level README](../README.md) for installation.

## CLI

```console
ctz scan --domain example.com [options]
ctz --domain example.com [options]        # same as `ctz scan`
ctz tui                                    # interactive UI
```

All options of the original script are supported with the same long names and
defaults (`ctz scan -h` lists them). The original multi-letter short options
(`-df -wl -vh -vwl -vs -vu -wf -ii -wi -sv -he -nu -zap -oj -od`) are accepted
too; `-d`, `-r`, `-p` and `-h` are native shorthands.

```console
ctz -d example.com
ctz -d example.com -wl default             # embedded DNS wordlist
ctz -df domains.txt -wl wordlist.txt -oj
ctz -d example.com -oj -sv -he -nu -zap
ctz -d example.com -p 22,80,443 -oj -od ./results
ctz -d example.com -oj --php2shell
sudo ctz -d example.com -oj --vpn
```

## Long scans: checkpoint and resume

A scan that saves its results (`--outjson`) records each target in
`ctz-checkpoint.jsonl` in the output directory as soon as that target is
finished, and each zone's target list as soon as the zone is enumerated. Every
record is flushed to disk before the scan moves on. If the scan stops part-way
(interrupt, crash, reboot, a failed zone), run the same command with `--resume`:

```console
ctz -df domains.txt -sv -he -oj --concurrency 4            # stops at hour 14
ctz -df domains.txt -sv -he -oj --concurrency 4 --resume   # continues
```

- `ctz scan --resume` on its own is enough: a resume uses the options the scan
  was started with, which are recorded in the checkpoint (never the ipinfo
  key), whether the TUI or the command line started it. Add `--outdir` if the
  scan used it. Any option given with `--resume` replaces the recorded one.
- Finished targets and enumerated zones are not repeated. Targets that were in
  progress when the scan stopped are scanned again.
- `--resume` with no checkpoint starts a new scan, so one command can be used
  for the first run and for every retry.
- Starting without `--resume` while a checkpoint exists is refused, so a day of
  progress is never overwritten by accident. `--restart` discards it.
- A checkpoint is resumed only with the same zones and the same options that
  shape a target's result (ports, `-sv`, `--nse`, `-he`, `--node2shell`,
  `--nemesiis`, `--vpn`, `--skip-sans`, `--waf`, `--ipinfo`, enumeration options, `--connected-only`).
  Otherwise ctz stops and lists what differs. Concurrency, rate delay and the
  nuclei, ZAP and whois options may change between runs.
- The checkpoint is deleted once the final results have been written.
- Only one scan can use a checkpoint at a time: a second ctz started on the
  same output directory while the first is running is refused.
- `--resume` also works without `--outjson`, for runs redirected from stdout.
- nuclei, ZAP and whois run after all targets and are not checkpointed: a scan
  that stops during them resumes at the start of that final stage.
- After a resume, `tool_metadata.resume` gives `restored_targets` and
  `first_started`: those targets were observed before `run_datetime`.
- The file holds scan results and is readable by its owner only.

`ctz tui --resume` opens the TUI already continuing the unfinished scan, with
no form to fill in (add `--outdir` if the scan used it, and `--domains-file`
for a checkpoint written by an earlier ctz).

When you run a scan from the TUI form and its output directory holds a
checkpoint, a window shows the unfinished scan and asks what to do:

- **Resume it** continues with the options it was started with, not the form's
  (output directory, ipinfo key, concurrency and rate delay still come from the
  form), and the log says so.
- **Discard it and start a new scan** deletes the checkpoint and scans with the
  form's options.
- `esc` goes back to the form and leaves the checkpoint as it is.

Differences from the script:

- Checkpoint and resume, described above, are not in the script.
- With several zones (`--domains-file`), a zone's targets are scanned as soon as
  that zone has been enumerated, while later zones are still being enumerated.
  A zone's own enumeration always finishes before any of its targets is
  scanned. `--enumerate-first` restores the script's order: enumerate every
  zone, then scan. With a single zone there is no difference. If enumeration
  of a later zone fails, the run stops as before, but scans of earlier zones
  have already sent traffic by then.
- `--concurrency N` scans up to N targets at the same time (1 to 32). The
  default is 1, like the script; the TUI defaults to 4. `--rate-delay` still
  applies within each target.
- `--connected-only` (`-co`) leaves targets that did not resolve, or that have
  no open TCP port and no VPN reply, out of `results` on stdout and in the saved file.
  `tool_metadata.excluded_targets` says how many were left out. The TUI has the
  same option as **Connected targets only**, and its results header shows the
  count.
- Every target has a `web_server` field next to `connected`: the web server
  software and version it discloses, for example `"nginx/1.24.0"`. It is the
  `Server` header of each HTTP(S) port (needs `--http-evidence`), or nmap's
  product and version when there is no header (needs `--service-version`).
  Different servers on different ports are joined with `, `; it is `null` when
  none was identified. The TUI shows it on the Summary and Overview tabs.
- Progress goes to stderr and JSON to stdout, as before, but console JSON is
  colorized only when stdout is a terminal (piping gives plain JSON).
- The default vhost wordlist and a 1,200-entry DNS brute-force wordlist are
  embedded in the binary. `--wordlist default` (`-wl default`) selects the
  embedded DNS list; any other value is read as a file path. DNS brute-forcing
  still runs only when `--wordlist` is given, as in the script, and needs
  `dnsx`.
- `--ports` is validated up front.
- Ctrl-C cancels the scan cleanly.
- nmap runs in two phases. A fast port-discovery pass (no `-sV`, no NSE) runs
  first, then service detection and NSE run against only the open ports, with
  `--script-timeout 30s`. A stalled detail scan therefore can't wipe out the
  basic results, which the script's single combined run can when it hits the
  per-host timeout.
- If nmap finds no open ports (or fails), a plain TCP connect probe of the same
  ports runs as a fallback so TLS and HTTP evidence are still collected.
- Scan failures are reported instead of dropped. A target gets an optional
  `scan_errors` array (omitted when empty) describing nmap errors, timeouts,
  unparseable output, or ports the fallback found that nmap missed. This is the
  only field not in the script's schema.
- As in the script, setting a dependent option implies its feature
  (`--vhost-wordlist`/`--vhost-url` → `--vhosts`, `--nse-scripts` → `--nse`,
  `--nuclei-severities`/`--nuclei-templates`/`--nuclei-headless` → `--nuclei`,
  `--node2shell`/`--nemesiis`/`--php2shell` → `--http-evidence`, any `--zap-*` → `--zap`).
- The Optimizely templates are embedded: `--nuclei-templates optimizely` selects
  them; any other value is passed to nuclei as a path (use `./optimizely` for a
  directory of that name).
- `--node2shell` reads only the `Server`, `X-Powered-By`, `X-Node-Version` and
  `X-Nodejs-Version` headers and ignores absent ones, as the script does.
- HTTP evidence never follows a redirect that leaves the supplied domains; the
  redirect response itself is recorded. The script follows redirects anywhere.
- Domains and discovered names must be plain DNS names; anything else is
  rejected or dropped. Lines starting with `#` in a domains file are comments.
- Each scan is saved to its own file, named with the local date and time in ISO
  8601 basic format: `connectivity-results-20261219T170512-0500.json`. Earlier
  scans are never replaced. Files are written with mode `0600`.
- The TUI strips terminal control characters from text that came from scanned
  hosts. The saved JSON keeps the original values.

### Node2Shell banner assessment

```console
ctz -df domains.txt --node2shell -p 80,443 -oj
```

Assesses CVE-2026-111497 (Node.js Brotli decoder) from version banners and adds a
`node2shell` object to each HTTP endpoint:

| Assessment | Meaning |
| --- | --- |
| `potentially_affected` | 22 before 22.23.4, 24 before 24.22.1, 26 before 26.12.1, or an end-of-life line; adds a high-priority hint |
| `patched_version_indicated` | the banner version has the fix for this CVE; later Node.js security fixes are not assessed |
| `unsupported_or_unmapped_version` | a release line the advisory does not cover |
| `runtime_version_unknown` | Node.js or a framework such as Express is named, without a version |
| `inconclusive` | no Node.js banner |
| `unreachable` | no response; `checked` is false |

It sends ordinary GET requests, never malformed Brotli data, and does not follow
redirects that leave the supplied domains. Banners can be stale, spoofed or
backported, so confirm against the installed runtime. See the
[Node.js advisory](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases).

### NemesIIS inventory

```console
ctz -df domains.txt --nemesiis -sv -oj
```

Lists servers that need the NemesIIS patch (CVE-2026-142748, ASP.NET on .NET
Framework) verified. The script's `--nemesiis` differs: it reads headers only,
names its assessments `potentially_exposed`, `iis_aspnet_enablement_unknown` and
`not_indicated`, counts `X-Powered-By: ASP.NET` as .NET Framework, and gives no
hint for IIS alone. ctz adds a `nemesiis` object to each HTTP endpoint and a hint
for every match:

| Assessment | Evidence | Hint |
| --- | --- | --- |
| `aspnet_framework_indicated` | `X-AspNet-Version`, `X-AspNetMvc-Version`, classic ASP.NET cookie names, `__VIEWSTATE` | high |
| `iis_detected` | IIS in `Server` or nmap's service data, `X-Powered-By: ASP.NET` | high |
| `http_sys_detected` | only `Microsoft-HTTPAPI` | medium |
| `inconclusive` | no sign of IIS; headers can be hidden, so this is not a clean result | none |
| `unreachable` | no response and no nmap match | none |

**It cannot tell whether a server is patched.** It sends ordinary GET requests, no
exploit payloads, does not follow redirects that leave the supplied domains, and
records cookie names but not values. `legacy_server` is true for IIS older than 10
(before Windows Server 2016), which may have no fix. `-sv` adds nmap's evidence
for servers that hide their headers. See the
[CISA alert](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching).

### PHP2Shell

`--php2shell` turns on `--http-evidence`, which always includes the PHP banner
check. Findings for CVE-2026-109618 and CVE-2026-109619 have `"name": "PHP2Shell"`
in `php_cve_findings`. The November 2026 flaws ctz also tracks have no `name`. See
[the version table](#php-versions). A server that hides its PHP version, or shows
only `PHP/7.4`, cannot be flagged.

### VPN exposure

```console
sudo ctz -d example.com -oj -sv --vpn
```

PPTP (TCP 1723) is in the default port list. `--vpn` adds it to a custom `--ports`
list and also probes UDP 500 (IKE), 1701 (L2TP) and 4500 (IPsec NAT-T). It needs
root, because nmap UDP scans use raw sockets. Under `sudo`, saved files belong to
root and sign-offs are read from root's configuration directory.

Results are in each target's `vpn.udp_ports`, apart from the TCP-only `ports`,
`services` and `connected`. Scan problems are in `vpn.errors`.

| State | Meaning | Hint |
| --- | --- | --- |
| `open` | the service replied | L2TP medium, others info |
| `open\|filtered` | no reply: open or silently firewalled, so inconclusive | none |
| `closed`, `filtered` | an ICMP unreachable came back | none |

An open TCP 1723 gives a high hint. It does not test GRE (IP protocol 47), which
PPTP also needs. Many L2TP/IPsec servers accept L2TP only inside the tunnel, so
UDP 1701 may stay silent even when L2TP is in use. `-sv` and `--nse` also apply to
the UDP scan.

### Certificate SANs

New hostnames on a scanned host's certificate are scanned too when they are under
one of the supplied domains, and so are the names on *their* certificates, until
nothing new turns up (at most 500 per scan). Each hostname is scanned once.
Wildcards are not hostnames, so they are only reported. `--skip-sans` turns the
extra scanning off. This is not in the original script.

A certificate can list anyone's domains, so names outside the supplied domains are
**never scanned**. They are called out instead, in the certificate's `san_findings`
and as `Certificate Names` hints:

| `kind` | Meaning | Severity |
| --- | --- | --- |
| `unrelated_domain` | a completely different domain | low; medium if no name on the certificate is related to the host |
| `internal_name` | a private name or address (`.local`, `.corp`, `10.x`, a single label) | low |
| `sibling_domain` | the same name under another suffix (`example.net` for `example.com`) | info |

Shared CDN and hosting certificates are a common, harmless cause of unrelated
names. To scan such a domain, add it to `--domains-file`.

Each result records how it was found: `discovered_from` names the host or domain and
`discovered_via` is `enumeration` or `certificate_san`. Supplied domains have neither.

### Optimizely detection

```console
ctz -df domains.txt -oj --nuclei-headless --nuclei-templates optimizely
```

`--nuclei-headless` passes `-headless` to nuclei and allows more time per
endpoint. Without it only the two static templates run, which cannot see tags
added by JavaScript (for example through Google Tag Manager).

- `optimizely-static`, `optimizely-headless` and `optimizely-self-hosted` report
  current use as `info` inventory hints. Use of Optimizely is not a vulnerability.
- `optimizely-static-indicators` and `optimizely-headless-indicators` look for the
  November 2026 incident indicators `1688360.cc` and `webshell.lol`, and give high
  hints. The headless one also matches any `.icu` host, which alone does not
  establish compromise.

Results describe the page as served now, not what it served during the incident.

## TUI

`ctz tui` opens a three-stage interface built with Bubble Tea and Lip Gloss:

1. **Form** – every option of the CLI, with defaults filled in (below).
2. **Progress** – spinner, progress bar and live log (`esc` cancels; `tab`
   browses targets that have already finished).
3. **Results** – browse targets, with Summary / Overview / TLS / HTTP / Hints tabs.

### Form

Move with `↑/↓`, toggle with `space`/`enter`, `ctrl+a` turns every scan option
on or off, and `ctrl+r` runs. The form scrolls to keep the selected row in view
on short terminals.

Each toggle has its settings underneath it: NSE script set; vhost wordlist,
scheme and base URL; nuclei severities and templates; ZAP image, spider
minutes, timeout and max endpoints. Editing one of these turns its toggle on
(the same implication the CLI applies), so what you see is what runs. PHP2Shell
is part of HTTP evidence, so the two are always on or off together. Node2Shell
and NemesIIS turn HTTP evidence on and Nuclei headless turns Nuclei on; switching the parent
off switches them off.

Defaults:

| Option | Default |
| --- | --- |
| Scan certificate SANs, Service versions, HTTP evidence, PHP2Shell, Save JSON | on |
| Connected targets only | off |
| Concurrency | 4 |
| Enumerate all zones first | off |
| WAF detection | on if `wafw00f` is installed |
| Registration (RDAP/whois) | on if `whois` is installed |
| DNS wordlist | `default` (embedded list, enables `dnsx` brute-force) if `dnsx` is installed, else empty |
| ipinfo.io | on if `$IPINFO_API_KEY` is set |
| VPN exposure (needs root; `ctrl+a` skips it otherwise), NSE scripts, Node2Shell, NemesIIS, Nuclei, Nuclei headless, ZAP, Vhost enumeration | off |

Options that need an extra tool start off unless the tool is present, so a
default run never stops on a missing dependency. NSE stays off because it is the
slowest option.

### While a scan runs

The progress bar moves as targets finish, with the elapsed time and, once the
first target is done, an estimate of the time left. The terminal's window title
shows the count (`ctz 12/40`), so a long scan can be watched from another tab.
With a concurrency above 1, each target in progress is listed with its current
step. While later zones are still being enumerated the target count is shown
as a lower bound (`3/12+`) and no time estimate is given.

With more than one zone there are two bars. **Overall** covers the whole run
and gives each zone an equal share, so its scale is fixed from the start even
though a zone's target count is unknown until it has been enumerated. **Zone**
shows the targets finished in the zone being scanned now. With one zone there
is a single bar. `tab` reviews finished targets; `esc` cancels.

### Results

| Key | Action |
| --- | --- |
| `↑/↓` or `j/k` | select target |
| `←/→`, `h/l`, `1`–`6` | switch tab |
| `pgup/pgdn` | scroll the detail pane; when the detail fits, page the target list |
| `[` / `]` | narrow / widen the target list |
| `/` | search targets by name, address, web server or open port; `enter` keeps the filter, `esc` clears it |
| `p` | priorities: findings counted by severity and category, to filter by (see below) |
| `f` | list only flagged targets: a high or critical finding, or something still to verify |
| `c` | hide targets that did not resolve or have no open ports |
| `o` | sort by worst finding instead of by name |
| `v` | sign off a finding on the selected target (see below) |
| `e` | export the worklist to `ctz-worklist.md` and `ctz-worklist.csv` in the output directory |
| `ctrl+o` | open a saved scan |
| `s` | save JSON; saving again updates the same file |
| `n` | new scan |
| `d` | dependency check |
| `q` | quit |

The list is a tree. Enumerated hosts sit under their domain, and a host found on a
certificate sits under the host that presented it, tagged `SAN`. When a filter hides
a parent, its children move up to the nearest host still listed. Sorting by worst
finding keeps each group together and ranks it by its worst host. Scans saved before
this was recorded show a flat list.

The marker before each target shows its state by shape (`●` has open ports, `?`
something still to verify, `○` no open ports or did not resolve) and its worst
open finding by colour: red for critical or high, amber for medium, blue for low,
green for none.

Long target names are truncated with `…` rather than wrapped; widen the list
with `]` to see more. The header shows which filters are on and how many
targets they leave.

#### Filtering by priority

`p` summarizes the scan's `prioritization_hints`: how many findings there are of
each severity and category, and on how many targets. `1`–`5` select a whole
severity, critical to info, and can be combined; `space` selects the highlighted
severity or category; `u` clears the selection. `enter` closes the popup, first
selecting the highlighted row if nothing is selected. Only targets with at least
one selected finding stay in the list, and the **Summary** findings and the
**Hints** tab show just those findings. It combines with `/`, `f` and `c`. Findings signed off as patched or
accepted are not counted.

#### Findings that need checking on the server

The PHP, Node2Shell and NemesIIS checks read banners. They can say "this server
may be affected" but not whether it is patched, so the TUI treats them as
questions rather than alarms:

| State | Badge | How it gets there |
| --- | --- | --- |
| to verify | amber `? VERIFY PHP 8.2.10` | the scan flagged it |
| patched | green `✓ PHP 8.2.10 PATCHED` | `v`, then `p` |
| accepted | grey `PHP 8.2.10 ACCEPTED` | `v`, then `a` (risk accepted or not applicable) |
| vulnerable | red `✗ PHP 8.2.10 VULNERABLE` | `v`, then `x` |

`v` opens a popup for the selected target that also says what to run on the
server to settle each item; `u` clears a sign-off. A target with something
still open has a `?` in the list.

Sign-offs are stored in `verified.json` in your configuration directory
(`~/.config/ctz/` on Linux) and applied to later scans, in the TUI and on the
command line, as a `verification` list on the target in the JSON. A sign-off
holds only while the scan keeps seeing the same thing: if the PHP version,
the CVEs flagged for it or the IIS assessment changes, the item goes back to "to verify".

The **Worklist** tab (`6`) lists every item across all targets, open ones first
with the steps to verify them. `e` exports it as a Markdown checklist and a CSV.

#### Opening saved results

`ctz tui --open path/to/results.json` shows a saved scan without
rescanning. `ctrl+o` on the results screen lists saved scans to choose from,
newest file first, with their date, targets and worst findings. On the form it
does the same, or returns to this session's results if there are any.

The list covers the output directory, the working directory and the folders
directly inside them, under any `.json` name. `/` takes the path of another file
or folder.

The first tab, **Summary**, is an at-a-glance view for the selected target. It
exists only in the TUI and is not part of the JSON output. From top to bottom:

- a badge row: connected or not, certificate state, WAF, the PHP banner version,
  and one badge per finding that needs checking on the server (amber until
  signed off)
- one bullet per severity, worst first: how many findings, and of which kinds
- **Open ports** as chips; ports flagged by the exposure hints (RDP, SMB,
  databases and so on) are coloured amber or red
- **TLS** per certificate: subject, issuer, a lifetime gauge with days left or
  days since expiry, whether the certificate covers the hostname (wildcards
  count for one label), and a self-signed marker
- **Web & technology**: server and `X-Powered-By` banners (merged with nmap's
  product/version), PHP status, WAF, and for each HTTP endpoint its status,
  title, redirect target and a security-header score gauge
- **Findings**: the top prioritization hints for the target, scan issues, and
  how many NSE scripts errored

"WAF POSSIBLE" means `wafw00f` saw attack-like requests answered differently but
could not name a product. An ordinary web server can cause that, so confirm it.
The JSON has `"detected": true` with the product `unknown`.

Card borders turn amber or red when something in them needs attention. The
Summary only repeats data already collected, so sections for features that
were not run show "not checked" or "none identified" rather than a result.

#### PHP versions

The Overview tab shows a `PHP` line whenever HTTP evidence ran: the version from the
`Server` / `X-Powered-By` banner and whether it falls in the range flagged for
these, or "version not disclosed":

| CVEs | Fixed in | Notes |
| --- | --- | --- |
| CVE-2026-109618, CVE-2026-109619 (PHP2Shell) | 8.2.35, 8.3.36, 8.4.27, 8.5.12 | October 21, 2026 |
| CVE-2026-115560, CVE-2026-129289 | 8.2.36, 8.3.37, 8.4.28, 8.5.13 | November 19, 2026; the second affects only PHP-FPM with connection reuse |

PHP 5.4 to 8.1 is flagged for all four and has no upstream fix. This is
banner-only triage. Banners can be stale, spoofed or backported, and many
hardened or CDN-fronted servers don't disclose a version, so a hit needs
confirming against the installed package and the vendor advisory.

### Dependency check

The TUI checks for the external tools on startup and opens a popup if
`subfinder` or `nmap` is missing. `ctrl+d` (or `d` on the results screen) reopens
it at any time; it updates live as you toggle options.

- green – found on `PATH`
- red – missing and needed by the selected options (blocks Run)
- yellow – missing but optional for the current options

Below the list it shows install commands for the missing tools for `apt`, `dnf`
and `pacman` (your distribution's is marked `▸`), plus `go install` /
`pipx` lines for tools that aren't packaged. The CLI prints the same hint when
it exits for missing dependencies.

## Troubleshooting

**`ERROR: Script execution failed (use -d to debug)` on NSE scripts.** These
come from nmap, not ctz; ctz stores each script's output as nmap reports it.
They show in the TUI as maroon italics with a hint and a command to reproduce
the run with debug output. With nmap 7.992 (built against Lua 5.4, running
with Lua 5.5 installed) the scripts that call `nmap.version_intensity()` in
their port rule (`http-server-header`, `https-redirect`, `hnap-info`,
`rpcinfo`, `vmware-version` and others, 13 in all) throw `attempt to index a
nil value` during a full `default,safe` run. They do not fail when run alone,
and the original script's nmap arguments produce the same errors. The cause is
not confirmed, so treat it as a likely nmap or packaging problem rather than a
target problem. The other script results in the same run are valid.

**Empty ports/TLS for a host that is clearly up.** Check the target's
`scan_errors`. A combined `-sV` + NSE scan can exceed nmap's per-host timeout,
in which case nmap reports nothing for the host; ctz's two-phase scan and
connect-probe fallback exist for this.

## Development

```console
go vet ./...
go test ./...
```

Tests need no network or external tools; commands are faked through
`internal/execx.Runner`.

## Layout

| Path | Purpose |
| --- | --- |
| `cmd/` | cobra commands (`scan`, `tui`) |
| `internal/runner` | scan pipeline; emits progress events used by CLI and TUI |
| `internal/enum` | subfinder / dnsx / gobuster enumeration |
| `internal/scan` | DNS resolution and nmap |
| `internal/tlsinfo`, `httpev`, `waf`, `nuclei`, `zap` | evidence collectors |
| `internal/registration`, `ipinfo` | RDAP/whois and ipinfo.io lookups |
| `internal/hints` | prioritization hints |
| `internal/model`, `report` | JSON schema types, output and colorizer |
| `internal/tui` | Bubble Tea UI |

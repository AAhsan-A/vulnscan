<div align="center">

# vulnscan

### Fifteen security scanners. One schema, one score, one console.

**A self-contained vulnerability scanner with a built-in pure-Python engine, a live web console, and styled reporting, that runs on Windows, macOS and Linux with a single install.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-informational)
![Tests](https://img.shields.io/badge/tests-39%20passing-brightgreen)
![Status](https://img.shields.io/badge/status-production--ready-success)

[Quickstart](#quickstart) · [Scanners](#scanners-at-a-glance) · [Command line](#command-line-use) · [Architecture](#architecture)

</div>

![Dashboard](docs/screenshot-dashboard.png)

<table>
  <tr>
    <td width="50%"><img src="docs/screenshot-network.png" alt="Network graph"><br><sub><b>Network</b> — radial host topology, colored by worst severity</sub></td>
    <td width="50%"><img src="docs/screenshot-vulns.png" alt="Vulnerabilities"><br><sub><b>Vulnerabilities</b> — unified, searchable finding explorer</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshot-results.png" alt="New scan"><br><sub><b>New scan</b> — live per-scanner progress and results</sub></td>
    <td width="50%" valign="top">

**What it does**

- Runs 15 scanners (9 pure-Python built-ins + 6 optional external tools)
- Normalizes, dedupes and severity-scores every finding into one schema
- Matches software versions to CVEs, with CVSS, CISA KEV and remediation
- Active web checks: reflected XSS, error-based SQLi, open redirect
- CIS-style compliance scoring and OWASP Top 10 mapping
- SQLite history, scan diffing, scheduled scans and webhook alerts
- Styled HTML and PDF reports, plus JSON and CSV export

    </td>
  </tr>
</table>

## Quickstart

```bash
git clone https://github.com/AAhsan-A/vulnscan.git && cd vulnscan
pip install -e .            # add --break-system-packages on Debian/Kali if pip asks
python -m vulnscan.web      # opens the console at http://127.0.0.1:8000
```

That is all it takes: the scanning engine, CVE feed, report templates and dashboard are bundled, so it works with no external tools. On Windows you can double-click `run.bat` instead. External scanners (nmap, nikto, nuclei and others) are detected automatically when present and add deeper coverage.

## Scanners at a glance

| Built-in (pure Python, no dependencies) | Optional external (auto-detected) |
| --- | --- |
| `portscan` TCP port and service discovery | `nmap` service/version + NSE scripts |
| `tlscheck` TLS protocols and certificates | `sslscan` / `testssl` TLS deep-dive |
| `webcheck` headers, cookies, CORS, methods | `nikto` web server misconfigurations |
| `webdiscover` exposed files and interfaces | `nuclei` template-based CVE detection |
| `webactive` reflected XSS, SQLi, open redirect | `whatweb` technology fingerprinting |
| `ftpcheck` / `smtpcheck` service checks | |
| `dnscheck` SPF, DMARC, CAA, zone transfer | |
| `sshaudit` credentialed host hardening | |

Anything not installed is reported as skipped, never as an error, so a scan always completes on the built-in engine alone.

## Overview

vulnscan is a vulnerability scan orchestrator. It runs several established
scanners against an authorized target, normalizes and deduplicates everything
they find into one schema, scores each finding by severity, and renders a
styled PDF or HTML report. Scan results are stored in SQLite so two scans can
be diffed to show what changed over time.

The design goal is a single, reproducible report from tools that otherwise
each produce their own incompatible output. One finding type reported by two
tools collapses into one entry, severity is assigned consistently, and the
reader is told exactly which scanners ran and which were skipped.

It can be driven two ways: a web dashboard (recommended) and a command line.

> **Authorized use only.** Scan systems you own or have explicit written
> permission to test. Unauthorized scanning is illegal in most jurisdictions.

## Built-in engine: runs anywhere, no external tools

vulnscan ships with a scanning engine written in pure Python that needs no
external programs and no native libraries. It covers TCP port and service
discovery, TLS and certificate checks (deprecated protocols, expired or
self-signed certificates), and HTTP checks (missing security headers, insecure
cookies, directory listing, technology fingerprinting). Because it is pure
Python, it runs on Windows, macOS and Linux with nothing but `pip install`.

The built-in engine covers: TCP port and service discovery (a common set or a
full 1-65535 sweep); TLS and certificate checks; HTTP security checks (headers,
cookies, permissive CORS, risky HTTP methods, directory listing); web content
discovery for exposed files and interfaces (.env, .git, backups, phpinfo, status
endpoints, admin panels); FTP checks (anonymous login and banner); SMTP checks
(STARTTLS and banner); DNS and email authentication checks (SPF, DMARC, CAA and
zone transfer); version-to-CVE matching; and authenticated SSH auditing.

The external scanners (nmap, nikto, sslscan, testssl.sh, nuclei, whatweb) are
optional. When they are present they add deeper coverage and their findings are
merged with the built-in results; when they are absent the scan still runs on
the built-in engine and the report notes what was skipped.

## Quick start: one command

Everything the tool needs is built in after a single install: the scanning
engine, the CVE signature feed, the report templates and the dashboard. No
external scanners, services or extra downloads are required, and it serves on a
production WSGI server (waitress), not a development server.

On Windows, double-click `run.bat`. On Linux or macOS:

```
chmod +x run.sh && ./run.sh
```

That installs the package and launches the console, opening your browser at
http://127.0.0.1:8000. To do it by hand instead:

```
pip install .               # on Windows add --break-system-packages if pip asks
vulnscan-gui                # or: python -m vulnscan.web
```

Open http://127.0.0.1:8000. The console opens on a Security Overview dashboard
with a left navigation rail and KPI tiles (scans, hosts, findings, critical,
high, CVEs), a severity donut, a risk trend, a detected-CVE panel, a
findings-by-scanner breakdown, top affected hosts, the most frequent findings,
and a recent-scans table, all aggregated from your scan history and
auto-refreshing. An Assets view rolls up each scanned host with its finding
counts and worst severity. The New Scan view runs scans and shows live results,
and the History view lists past scans. Enter a target and a scope, pick a scan
profile and port depth, and run a scan. The PDF
report needs the WeasyPrint native libraries; where those are absent (common on
Windows) the dashboard still produces the HTML report and its "Save as PDF"
button uses the browser to make the PDF.

For the full external toolchain preinstalled, use the container, which bundles
every scanner so nothing is installed on the host except Docker:

```
docker compose up --build        # first run builds the image
```

On Kali or Debian you can instead install the external tools on the host:

```
./install.sh            # installs the external scanners + the app
python3 -m vulnscan.web
```

### Running from VS Code

Open the folder in VS Code and run `python3 -m vulnscan.web` in the integrated
terminal. VS Code detects the port and offers to forward it, so you can click
the localhost link straight from the terminal. This works the same when VS Code
is remoted into WSL or an SSH host, because the server binds to localhost and
does not try to open a browser on the server side. Pass `--open` only when you
are running on your own desktop and want a browser opened automatically.

The dashboard shows which scanners are available in your environment, enforces
the scope allow-list on every scan, streams per-tool progress, and offers the
PDF and HTML report for download when the scan finishes.

## Scope and authorization

Scope enforcement is a setting. With it on, the scope list is an allow-list and a
target is refused unless it matches, which guards against accidental
out-of-scope scans. With it off (the dashboard default), any target you enter is
scanned, the way nmap or Nessus behave, and you are responsible for ensuring you
are authorized. Only scan systems you own or have explicit written permission to
test; unauthorized scanning is illegal in most jurisdictions. Subnet expansion
is always bounded by max_hosts.

## Install

```
git clone https://github.com/AAhsan-A/vulnscan.git && cd vulnscan
pip install -r requirements.txt        # or: pip install -e .
```

The scanners themselves are external programs. Install whichever you want
available; any that are missing are reported as skipped rather than causing a
failure.

```
sudo apt install nmap nikto sslscan        # Debian / Kali / Ubuntu
git clone https://github.com/testssl/testssl.sh ~/tools/testssl
# nuclei: install from projectdiscovery, then: nuclei -update-templates
```

WeasyPrint needs its own system libraries (pango, cairo, gdk-pixbuf) for PDF
output. On Debian based systems: `sudo apt install libpango-1.0-0
libpangocairo-1.0-0 libgdk-pixbuf2.0-0`.

## Command line use

The CLI is an alternative to the dashboard for scripting and CI. Create a
config, set the scope, then scan.

```
vulnscan init                               # writes vulnscan.yml
vulnscan list-tools                         # show which scanners are available
vulnscan scan https://127.0.0.1/ --config vulnscan.yml --out report.pdf --html
vulnscan diff  https://127.0.0.1/ --config vulnscan.yml
vulnscan history https://127.0.0.1/
vulnscan update-kev                         # refresh the CISA KEV cache (needs network)
```

Scope can also be passed inline for a one-off run:

```
vulnscan scan 192.168.56.12 --scope 192.168.56.0/24 --out report.pdf
```

## Scanners integrated

nmap drives service and version discovery plus the default NSE scripts.
sslscan and testssl.sh assess the TLS configuration and certificate. nikto
checks the web server for misconfigurations and known issues. nuclei adds
template based detection with native CVE and severity data. whatweb
fingerprints the web technology stack. Each is a self-contained runner behind a
common interface, so adding another tool is a matter of dropping one module
into `vulnscan/runners/`.

## Vulnerability detection

Beyond discovering services, vulnscan matches detected software versions against
a signature feed and reports the known CVEs for that version, with CVSS, KEV
membership and remediation. The feed lives in `vulnscan/data/signatures.json`
and is designed to be extended like a plugin set: each entry maps a product and
a version condition (less-than, equal, or a range) to one or more CVEs. This is
what turns service discovery into vulnerability detection. nuclei, when present,
adds template-based detection alongside it.

## Active web vulnerability checks

The webactive scanner injects benign probe values into URL parameters and
detects reflected cross-site scripting, error-based SQL injection and open
redirects, mapping each to its CWE and OWASP category. This is active testing and
should only be run against systems you are authorized to test.

## Network graph

The Network view renders the scanned hosts as a live radial topology around a
central scanner node, each host glowing in its worst-severity colour and sized by
finding count, for an at-a-glance map of the environment.

## Authenticated web scanning

A scan can carry a Cookie or Authorization header so the HTTP and content checks
run against pages behind a login. The credentials are used for that scan only
and are not stored.

## Vulnerabilities explorer

The Vulnerabilities view aggregates every finding across all scans into one
searchable, severity-filterable table with CVE, source and target columns, and a
CSV export of the full set, the way a scanner's central vulnerability list works.

## Compliance scoring

Every scan is evaluated against a set of CIS-style controls (deprecated TLS
disabled, valid certificate, security headers present, no exposed source or
secrets, SSH key-only auth, no direct root login, no known-vulnerable software,
no passwordless sudo, no high-risk exposed services) and given a compliance
score with a pass or fail reason per control. The score appears on the scan
result, on the dashboard, and in a dedicated Compliance view.

## Online CVE enrichment

Enable "Enrich CVEs online" in Settings to look up live CVSS scores from the
National Vulnerability Database for detected CVEs. Results are cached on disk so
each CVE is fetched once, and the lookup is best-effort: if there is no internet
access the scan proceeds on the bundled feed unchanged. It is off by default.

## Alerts and settings

The Settings view stores the organization and assessor shown on reports and an
optional alert webhook. When a scan finds something new compared with the
previous scan of that target, vulnscan POSTs a JSON summary to the webhook, so a
scheduled scan can notify a Slack, Teams, Discord or custom endpoint on drift.
A test button confirms the webhook before you rely on it.

## Scheduled scans and change tracking

The Schedules view sets up recurring scans: give a target, scope and interval,
and a background scheduler runs them while the console is open, each firing
rescheduling itself. The Changes view compares a target's two most recent scans
and lists what is new and what was resolved, so drift and newly exposed services
are visible over time.

## Authenticated (credentialed) scanning

When SSH credentials are supplied for a scan, vulnscan logs into the host and
inspects it from the inside, the way a credentialed Nessus scan does. It
identifies the operating system and kernel, flags password authentication in
use, direct root login, passwordless sudo and world-writable system files, and
counts pending package updates. All commands are read-only, the runner executes
only when credentials are provided, and the credentials are used for that scan
alone and never written to the history database. It needs the paramiko package,
which is listed in the requirements.

## Subnet scanning

A target can be a single host, a URL, or a CIDR range such as `192.168.1.0/24`.
A range is expanded to its hosts, each is scanned, and the results are
aggregated into one report with a per-host breakdown. The number of hosts is
capped by `max_hosts` in the config.

## Scan profiles

The dashboard offers profiles that select a scanner set for the job: Full,
Quick (built-in only), Network, Web application, and TLS. They work like a
scan policy, so you do not tick scanners by hand for a common task.

## Severity and risk scoring

Severity is taken from CVSS where a CVE is known, overridden to at least High
when the CVE is on the CISA Known Exploited Vulnerabilities catalog, taken from
the tool directly when it supplies a specific severity, and otherwise assigned
by a keyword rubric. Findings are tagged with a CWE and OWASP Top 10 category
where the text allows. The aggregate risk score is a saturating weighted sum of
findings by severity, mapped to a letter grade on the report cover.

## Architecture

```
runners/*            each wraps one scanner, emits normalized Finding objects
  -> normalize/severity.py   CVSS banding, KEV override, heuristic rubric
  -> normalize/enrich.py     CWE and OWASP tagging, KEV membership
  -> normalize/dedup.py      merge cross-tool duplicates, order by risk
  -> storage/db.py           SQLite scan history and diffing
  -> report/render.py        Jinja2 template, SVG charts, WeasyPrint PDF
engine.py            resolves applicable runners, runs them in parallel,
                     enforces scope, assembles the ScanReport
```

## Tests

```
python -m pytest tests/ -q
```

The suite covers severity banding, the KEV override, the heuristic rubric,
CWE/OWASP tagging, cross-tool deduplication, scope enforcement and nmap XML
parsing.

## Reports and export

Every scan produces a styled HTML report and, where WeasyPrint is available, a
matching PDF. The report includes an executive summary, a table of identified
CVEs with CVSS and KEV status, an OWASP Top 10 breakdown, per-host findings and
detailed finding cards. The dashboard exports the findings as JSON and CSV, the
findings view has severity filters and a search box, and scans can be deleted
from the History view. Scans are stored in SQLite so the command line `diff`
shows what changed between two scans of a target.

## Status

Fully implemented and tested: the built-in pure-Python engine (portscan,
tlscheck, webcheck), the nmap, sslscan, testssl.sh and nikto runners,
normalization, scoring, enrichment, deduplication, the SQLite history and diff,
the web dashboard with live progress and export, and the HTML and PDF report
generator. The nuclei and whatweb runners activate automatically once those
tools are present on the host; where they are not, the report records them as
skipped with the reason. The bundled KEV list is a historical subset for
offline use and is replaced by the live feed with `vulnscan update-kev`.

## Roadmap

The current foundation (a plugin-style runner architecture, normalization,
scoring, a CVE signature feed, a web UI, history and reporting) is the base for
deeper capability. Natural next steps, roughly in order of value: grow the
signature feed and add an online NVD or Vulners lookup for live CVE coverage;
authenticated scanning over SSH and WinRM for patch and configuration checks;
CIS-style compliance profiles; scheduled recurring scans with change
notifications; a SARIF export for CI pipelines; and a richer multi-host view in
the dashboard.

## Authors

vulnscan is built and maintained by:

- [@AAhsan-A](https://github.com/AAhsan-A)
- [@Baddie404x](https://github.com/Baddie404x)

Contributions are welcome via pull request.

## License

Released under the [MIT License](LICENSE).

---

Use this only against systems you own or have written permission to test.

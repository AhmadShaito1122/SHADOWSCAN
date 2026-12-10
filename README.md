# SHADOWSCAN

**SHADOWSCAN** is an advanced, professional **network and web penetration testing framework** for **authorized security assessments**.  
It automates recon, scanning, enumeration, web testing, vulnerability checks, and reporting by orchestrating multiple pentest tools into one workflow.

> **Created by:** Ahmad Shaito  
> **Version:** 3.0.0

---

## ⚠️ Legal / Ethical Notice

**Use SHADOWSCAN only on systems you own or have explicit written permission to test.**

- Unauthorized scanning/testing may be illegal.
- Get written authorization before running any assessment.
- Respect scope, rules of engagement, and safe testing windows.
- Automated findings can include false positives — **manually validate before reporting**.

This tool is for educational, lab, and authorized penetration testing use.

---

## What SHADOWSCAN Does

SHADOWSCAN runs a structured pentest workflow and generates a full report with evidence.

### Workflow (How it works)
1. **Preflight & setup**
   - Confirms authorization
   - Detects installed tools (skips missing ones)
   - Creates an output workspace (`recon/`, `network/`, `enum/`, `web/`, `vuln/`, `logs/`, `poc/`)
2. **Reconnaissance**
   - DNS/WHOIS/headers/tech fingerprinting
   - Subdomain/OSINT discovery (passive/active depending on profile/tools)
3. **Network scanning**
   - Port discovery and service/version detection (Nmap + optional fast scanners)
   - UDP scan (profile-based)
4. **Service enumeration**
   - Protocol-specific checks (SMB/FTP/SSH/SMTP/DNS/SNMP/LDAP/RDP/DB/NFS/Redis/etc.)
5. **Web application testing**
   - Live web target validation (httpx)
   - Headers/tech/CMS checks
   - Directory/content discovery, crawling, parameter discovery
   - Nuclei/Nikto/Wapiti/Nmap HTTP scripts/SSL checks
   - Optional intrusive modules (only if enabled)
6. **Vulnerability assessment & correlation**
   - Nmap vuln/vulners checks (XML parsed)
   - Searchsploit correlation (from Nmap XML)
   - Nuclei JSONL + Nmap XML + text evidence parsing
   - Confidence/correlation scoring and PoC/evidence snippets
7. **Attackable assets / devices & machines (new)**
   - Parses discovered hosts/services from Nmap XML
   - Scores exposed/risky services and findings to rank attackable assets
   - Exports asset inventory and attack-surface ranking
8. **Reporting**
   - Generates Markdown + HTML dashboard + JSON/CSV findings/assets exports
   - Saves raw tool outputs as evidence

---

## Key Features

- **Interactive TUI menu** (easy setup)
- **2 test profiles**
  - **Normal Test**: standard coverage (top 1000 TCP ports, core scans)
  - **Deep Test**: full coverage (all TCP ports, UDP top 100, extended scripts, deeper web/OSINT/vuln checks)
- **Dynamic scan control**
  - Modes: `full`, `network`, `web`, `assets` (device/machine attack-surface discovery)
  - Phase selection: `--only` / `--skip`
  - `--config` (JSON profile/config), `--dry-run`, `--resume`, `--timeout`
- **Multi-tool orchestration**
  - Uses many Kali tools when available and skips missing ones safely
- **Attackable devices/machines feature (new)**
  - Discovers live hosts/services (Nmap/XML parsing)
  - Builds an asset inventory and ranks attackable assets by exposure/risk score
  - Exports `logs/assets.json/csv` and `logs/attackable-assets.json/csv`
  - HTML tab: **Attackable Assets** (ranked devices/machines with reasons/evidence)
- **Real-finding improvements**
  - Parses Nuclei JSONL and Nmap XML script outputs (plus text fallback)
  - Correlates/dedupes findings and assigns confidence (`Confirmed/Likely/Needs Review`)
  - Saves PoC/evidence snippets in `poc/` and confirmed subset exports
- **Professional reporting (multi-view)**
  - HTML dashboard with tabs: **Dashboard / Top Findings / All Findings / Attackable Assets / Screenshots / Artifacts / Raw Report**
  - Findings table supports filter/search, export CSV/JSON, copy Markdown, and triage status import/export
  - Markdown report + JSON/CSV exports + raw evidence

---

## Tools / Integrations (when installed)

SHADOWSCAN detects and uses available tools (it does **not** require all of them).

### Recon / OSINT / Discovery
`whois`, `dig`, `host`, `nslookup`, `curl`, `theHarvester`, `subfinder`, `assetfinder`, `sublist3r`, `amass`, `dnsenum`, `dnsrecon`, `fierce`, `dnsx`, `crt.sh` (via curl), `whatweb`, `wafw00f`, `httpx`, `httprobe`

### Network Scanning
`nmap`, `masscan`, `rustscan`, `naabu`, `unicornscan`

### Service Enumeration / AD / Infra
`nmap` NSE scripts, `smbclient`, `smbmap`, `enum4linux`, `enum4linux-ng`, `rpcclient`, `nbtscan`, `netexec` (`nxc`), `crackmapexec`, `ldapsearch`, `ldapdomaindump`, `snmpwalk`, `onesixtyone`, `snmp-check`, `smtp-user-enum`, `rpcinfo`, `showmount`, `ike-scan`, `ssh-audit`, `kerbrute` (opt-in)

### Web Application Testing
`httpx`, `whatweb`, `nikto`, `gobuster`, `ffuf`, `dirsearch`, `dirb`, `feroxbuster`, `wfuzz`, `katana`, `gau`, `waybackurls`, `hakrawler`, `arjun`, `paramspider`, `nuclei`, `wapiti`, `wpscan`, `droopescan`, `joomscan`, `testssl.sh`, `sslscan`, `sslyze`, `gowitness`, `eyewitness`, `kiterunner` (`kr`)

### Vulnerability / Correlation
`nmap --script vuln`, `nmap vulners/vulscan`, `nuclei`, `searchsploit`

### Optional Intrusive Modules (explicit opt-in only)
`sqlmap`, `hydra`, `commix`, `dalfox`

> **Note:** More tools = better coverage. But “perfect results” are not guaranteed. Manual validation is required for real findings.

---

## Requirements

- **OS:** Kali Linux / Linux (Kali recommended)
- **Shell:** `bash`
- **Recommended:** `python3`, `nmap`, `curl`
- **Recommended privilege:** `sudo` (for better Nmap/UDP/OS detection coverage)

### Install common tools (Kali example)
```bash
sudo apt update
sudo apt install -y nmap curl dnsutils whois python3 \
  nikto gobuster ffuf nuclei whatweb wafw00f sqlmap hydra \
  smbclient enum4linux smbmap snmp onesixtyone sslscan testssl \
  seclists feroxbuster amass subfinder dnsrecon
```

Install additional tools as needed (e.g. `netexec`, `gowitness`, `kiterunner`, `dnsx`, `ldapdomaindump`, `kerbrute`).

### Quick tool check (recommended)
```bash
for t in nmap curl python3 httpx nuclei nikto gobuster ffuf feroxbuster whatweb wafw00f subfinder amass dnsx naabu rustscan masscan testssl sslscan gowitness eyewitness searchsploit netexec enum4linux-ng smbmap rpcclient ldapsearch snmpwalk hydra sqlmap dalfox; do   command -v "$t" >/dev/null && echo "[OK] $t" || echo "[MISSING] $t"; done
```

---

## Installation

```bash
git clone https://github.com/<your-username>/SHADOWSCAN.git
cd SHADOWSCAN
chmod +x shadowscan.sh
```

Optional (run globally):
```bash
sudo ln -s "$(pwd)/shadowscan.sh" /usr/local/bin/shadowscan
```

---

## How to Run

### 1) Interactive Menu (Recommended)
```bash
sudo ./shadowscan.sh
```
The menu lets you choose:
- Target (IP/host/URL/CIDR)
- Mode (`full` / `network` / `web` / `assets`)
- Profile (**Normal Test** / **Deep Test**)
- Ports, dry-run, resume, timeout
- Optional modules (SQLMap/brute/commix/dalfox/web helpers)
- Skip/Only phases
- Authorization confirmation

### 2) Normal Test (Standard)
```bash
sudo ./shadowscan.sh -t 10.10.10.10 -m full -i normal --authorized -o ./scan_normal
```

### 3) Deep Test (All checks / Advanced tools)
```bash
sudo ./shadowscan.sh -t 10.10.10.10 -m full -i deep --authorized -o ./scan_deep
```

### 4) Web-Only Test
```bash
./shadowscan.sh -t https://example.com -m web -i deep --authorized -o ./scan_web
```

### 5) Multi-Target Scan
`targets.txt`:
```text
192.168.1.10
192.168.1.20
https://app.example.com
```

Run:
```bash
sudo ./shadowscan.sh -L targets.txt -m full -i normal --authorized -o ./scan_multi
```

### 6) Use Config Profiles
```bash
sudo ./shadowscan.sh --config profiles/normal.json -t 10.10.10.10 --authorized
sudo ./shadowscan.sh --config profiles/deep.json   -t 10.10.10.10 --authorized
```

### 7) Dry Run / Resume / Focused Retest
```bash
# Preview commands (no execution)
sudo ./shadowscan.sh -t 10.10.10.10 -m full -i deep --dry-run --authorized

# Resume in same output folder
sudo ./shadowscan.sh -t 10.10.10.10 -m full -i deep --resume --authorized -o ./scan_deep

# Only web + vuln phases
sudo ./shadowscan.sh -t https://example.com -m full --only web,vuln --authorized
```

---

## Command-Line Options

```text
-t, --target <host|ip|url>       Target
-L, --targets-file <file>        Targets file (one per line)
-o, --output <dir>               Output directory
-m, --mode <network|web|full|assets>  Scan mode (default: full; assets = devices/machines attack-surface ranking)
-i, --intensity <normal|deep>    Profile (default: normal)
-p, --ports <spec>               top-100 | top-1000 | full | custom ports
    --rate <n>                   Scan rate hint
    --threads <n>                Web fuzzing threads
-w, --wordlist <file>            Directory wordlist
    --no-ping                    Treat host as up (-Pn)

    --enable-sqlmap              Enable SQLMap (intrusive, opt-in)
    --enable-brute               Enable cautious brute/auth checks (intrusive, opt-in)
    --enable-commix              Enable commix (intrusive, opt-in)
    --enable-dalfox              Enable dalfox active XSS tests (opt-in)

    --disable-wapiti             Disable Wapiti
    --disable-arjun              Disable Arjun
    --disable-crawl              Disable crawl/discovery

    --skip <phases>              Skip: recon,network,enum,web,vuln
    --only <phases>              Run only selected phases
    --config <file.json>         Load config JSON
    --profile <normal|deep>      Set profile
    --dry-run                    Show commands only (no execution)
    --resume                     Skip completed tool outputs
    --timeout <sec>              Per-tool timeout (0 = none)
    --max-runtime <min>          Max runtime (0 = unlimited)
    --exclude <list>             Excluded targets/hosts (scope guard; skipped)
    --format <all|md|html|json>  Report format

-v, --verbose                    Verbose logging
    --authorized                 Confirm written authorization (non-interactive)
    --menu                       Launch interactive menu
-h, --help                       Show help
```

---

## Output & Reports (Multi-View)

Each run creates a timestamped folder (or your `-o` folder):

```text
pentest_<target>_<timestamp>/
├── report.md                      # Full Markdown report (evidence + findings)
├── report.html                    # Professional multi-view HTML dashboard
├── recon/                         # DNS/WHOIS/OSINT/subdomains/tech fingerprinting
├── network/                       # Nmap/masscan/rustscan/naabu outputs (+ attack surface summary)
├── enum/                          # SMB/FTP/SMTP/SNMP/LDAP/RDP/DB/NFS/SSH enum outputs
├── web/                           # httpx/nikto/gobuster/ffuf/nuclei/wapiti/ssl/screenshots
├── vuln/                          # Nmap vuln/vulners/searchsploit and vuln artifacts
├── poc/                           # Auto-extracted PoC/evidence snippets for top findings
└── logs/
    ├── shadowscan.log             # Execution log
    ├── tool_inventory.txt         # Detected/missing tools
    ├── summary.json               # Machine-readable summary
    ├── config.json               # Run configuration
    ├── findings.json              # Extracted findings (all, normalized)
    ├── findings.csv               # Extracted findings (CSV)
    ├── findings-confirmed.json    # High-signal subset (Likely/Confirmed)
    ├── findings-confirmed.csv     # High-signal subset (CSV)
    ├── assets.json                # Discovered devices/machines inventory
    ├── assets.csv                 # Asset inventory (CSV)
    ├── attackable-assets.json     # Ranked attackable assets
    └── attackable-assets.csv      # Ranked attackable assets (CSV)
```

### HTML Report Tabs
- **Dashboard**: full report overview + metrics
- **Top Findings**: prioritized findings (Critical/High/Medium first)
- **All Findings**: all extracted findings with search/filter, CSV/JSON export, Markdown copy, triage status import/export
- **Attackable Assets**: discovered devices/machines ranked by attack-surface/risk score (new feature)
- **Screenshots**: web screenshots (if `gowitness`/`eyewitness` captured them)
- **Artifacts**: all saved output/evidence files
- **Raw Report**: full Markdown report in raw form

### Findings Quality / "Real Findings" Notes
- Findings are auto-extracted from tool-native outputs (Nuclei JSONL, Nmap XML, scan artifacts) plus text fallback.
- Each finding includes severity, confidence, evidence, source, references (CVE when detected), and a PoC hint.
- **Manual validation is still required** before reporting a vulnerability as confirmed/exploitable.

## Best Results (Real Findings)

For the best possible results:
- Run **Deep Test** with `sudo`
- Install more supported tools (SHADOWSCAN will use what’s available)
- Use only in-scope authorized targets
- Manually validate findings (PoC, impact, false-positive review)
- Use the HTML Findings view + raw evidence files for verification

> No automated scanner can guarantee perfect or fully real findings. SHADOWSCAN maximizes coverage and organizes evidence for validation.

---

## Project Structure

```text
SHADOWSCAN/
├── shadowscan.sh
├── README.md
├── .gitignore
└── profiles/
    ├── normal.json
    └── deep.json
```

---

## Author

**Ahmad Shaito**  
SHADOWSCAN - Advanced Network & Web Penetration Testing Framework

---

## Disclaimer

This project is provided for **authorized security testing and educational purposes only**.  
The author is not responsible for misuse or damage caused by this tool.


## Output Structure

```text
pentest_<target>_<timestamp>/
├── report.md
├── report.html
├── recon/
├── network/
├── enum/
├── web/
├── vuln/
├── poc/
└── logs/
    ├── shadowscan.log
    ├── summary.json
    ├── config.json
    ├── findings.json / findings.csv
    ├── findings-confirmed.json / findings-confirmed.csv
    ├── assets.json / assets.csv
    └── attackable-assets.json / attackable-assets.csv
```

## Full Tool Check (recommended before real scans)

Run a quick check on your Kali system:

```bash
for t in nmap curl python3 httpx nuclei nikto gobuster ffuf feroxbuster whatweb wafw00f subfinder amass dnsx naabu rustscan masscan testssl sslscan gowitness eyewitness searchsploit netexec enum4linux-ng smbmap rpcclient ldapsearch snmpwalk hydra sqlmap dalfox; do command -v "$t" >/dev/null && echo "[OK] $t" || echo "[MISSING] $t"; done
```

Missing tools are skipped automatically, but coverage/real-finding quality improves when key tools are installed.

## Notes on "Real Findings"

- SHADOWSCAN prioritizes evidence from tool-native outputs (Nuclei JSONL, Nmap XML, service/web scan artifacts).
- Findings are labeled **Likely / Needs Review / Confirmed** (triage in HTML) and should be manually validated.
- Use only in authorized scopes. Do not run intrusive modules without permission.

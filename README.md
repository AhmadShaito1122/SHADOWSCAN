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
   - Creates an output workspace (`recon/`, `network/`, `enum/`, `web/`, `vuln/`, `logs/`)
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
   - Nmap vuln/vulners checks
   - Searchsploit correlation (from Nmap XML)
   - Indicator extraction (CVE/version/weak config patterns)
7. **Reporting**
   - Generates Markdown + HTML dashboard + JSON/CSV findings exports
   - Saves raw tool outputs as evidence

---

## Key Features

- **Interactive TUI menu** (easy setup)
- **2 test profiles**
  - **Normal Test**: standard coverage (top 1000 TCP ports, core scans)
  - **Deep Test**: full coverage (all TCP ports, UDP top 100, extended scripts, deeper web/OSINT/vuln checks)
- **Dynamic scan control**
  - Modes: `full`, `network`, `web`
  - Phase selection: `--only` / `--skip`
  - `--config` (JSON profile/config), `--dry-run`, `--resume`, `--timeout`
- **Multi-tool orchestration**
  - Uses many Kali tools when available and skips missing ones safely
- **Professional reporting (multi-view)**
  - HTML dashboard with tabs: **Dashboard / Findings / Artifacts / Raw Report**
  - Findings table shows **all extracted results** + filter/search box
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
- Mode (`full` / `network` / `web`)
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
-m, --mode <network|web|full>    Scan mode (default: full)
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
    --exclude <list>             Exclusions (report note)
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
shadowscan_<target>_<timestamp>/
├── report.md
├── report.html
├── recon/
├── network/
├── enum/
├── web/
├── vuln/
└── logs/
    ├── pentest.log
    ├── run.meta
    ├── config.json
    ├── summary.json
    ├── findings.json
    └── findings.csv
```

### HTML Dashboard (User-Friendly)
Open `report.html` in a browser to view:
- **Dashboard**: summary cards + full report view
- **Findings**: all auto-extracted results (filter/search supported)
- **Artifacts**: all saved evidence/output files
- **Raw Report**: raw Markdown report

Open it:
```bash
xdg-open ./scan_deep/report.html
# or
firefox ./scan_deep/report.html
```

### Other outputs
- `report.md` = full professional Markdown report
- `logs/findings.json` / `logs/findings.csv` = extracted findings (for triage/tracking)
- `logs/summary.json` = machine-readable run summary
- `logs/config.json` = scan configuration snapshot
- `recon/network/enum/web/vuln/` = raw tool evidence

---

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

# SHADOWSCAN

**SHADOWSCAN** is an advanced, professional network and web penetration testing framework for **authorized security assessments**.  
It orchestrates trusted open-source security tools into a single workflow (recon → scanning → enumeration → web testing → vulnerability assessment → reporting).

> Created by **Ahmad Shaito**

---

## ⚠️ Legal / Ethical Notice

**Use SHADOWSCAN only on systems you own or have explicit written permission to test.**  
Unauthorized scanning/testing may be illegal and harmful.

- Get written authorization before running any assessment.
- Respect scope, rate limits, and testing windows.
- Validate automated findings manually before reporting.

This project is intended for defensive security testing, labs, and approved penetration tests.

---

## Features

- **Professional interactive interface (TUI/menu)**
  - Run with no arguments to configure a scan interactively.
- **Two test profiles**
  - **Normal Test**: standard coverage (top 1000 TCP ports, core service enumeration, standard web/vulnerability scans, full report)
  - **Deep Test**: full/deep coverage (all TCP ports, UDP top 100, extended NSE scripts, OSINT/subdomains, crawl + parameter discovery, Nikto/Nmap HTTP checks, Wapiti, Nuclei, SSL/CMS checks, vulners/searchsploit correlation, full report)
- **Dynamic scan control**
  - Modes: `network`, `web`, `full`
  - Phase selection: `--only` / `--skip` (`recon,network,enum,web,vuln`)
  - Config file support (`--config`)
  - Dry run (`--dry-run`) and resume (`--resume`)
  - Per-tool timeout (`--timeout`)
- **Tool-aware orchestration**
  - Detects installed tools automatically and skips missing ones.
  - Logs commands, outputs, and exit codes.
- **Professional reporting**
  - Markdown report (`report.md`)
  - HTML report (`report.html`)
  - JSON summary (`logs/summary.json`)
  - Config snapshot (`logs/config.json`)
  - Raw evidence saved by phase

---

## Tool Coverage (when installed)

SHADOWSCAN can use many common Kali/Linux pentest tools, including:

### Recon / OSINT
`whois`, `dig`, `host`, `theHarvester`, `subfinder`, `assetfinder`, `sublist3r`, `amass`, `dnsenum`, `dnsrecon`, `fierce`, `crt.sh` lookup (via curl), `httpx`, `whatweb`, `wafw00f`

### Network Scanning
`nmap`, `masscan`, `rustscan`, `naabu`

### Service Enumeration
`nmap` NSE scripts, `smbclient`, `smbmap`, `enum4linux`, `enum4linux-ng`, `rpcinfo`, `nbtscan`, `netexec` / `crackmapexec`, `snmpwalk`, `onesixtyone`, `snmp-check`, `ldapsearch`, `smtp-user-enum`, `showmount`, `ike-scan`

### Web Application Testing
`whatweb`, `nikto`, `gobuster`, `ffuf`, `dirsearch`, `dirb`, `feroxbuster`, `katana`, `gau`, `waybackurls`, `hakrawler`, `arjun`, `nuclei`, `wpscan`, `droopescan`, `joomscan`, `testssl`, `sslscan`, `sslyze`, `wapiti`

### Vulnerability / Correlation
`nmap --script vuln`, `nmap vulners/vulscan`, `nuclei`, `searchsploit`

### Optional Intrusive Modules (explicit opt-in only)
`sqlmap`, `hydra`, `commix`, `dalfox`

> The script does **not** require all tools. It checks what is available and continues.

---

## Requirements

- **OS:** Kali Linux / Linux (recommended: Kali)
- **Shell:** `bash`
- **Recommended:** `python3` (for report/config helpers), `nmap`, `curl`
- **Privileges:** `sudo` recommended for best scan coverage (OS detection, UDP, some Nmap features)

Install common tools on Kali (example):
```bash
sudo apt update
sudo apt install -y nmap curl dnsutils whois nikto gobuster ffuf nuclei whatweb wafw00f sqlmap hydra smbclient enum4linux smbmap snmp onesixtyone sslscan testssl wafw00f seclists
```

(Install additional tools as needed for your environment.)

---

## Installation

```bash
git clone https://github.com/<your-username>/SHADOWSCAN.git
cd SHADOWSCAN
chmod +x shadowscan.sh
```

Optional: run from anywhere
```bash
sudo ln -s "$(pwd)/shadowscan.sh" /usr/local/bin/shadowscan
```

---

## Usage

### 1) Interactive Menu (Recommended)
```bash
sudo ./shadowscan.sh
```
This opens the SHADOWSCAN interface where you can choose:
- target
- mode (full/network/web)
- profile (**Normal Test** or **Deep Test**)
- ports/options
- optional modules
- authorization confirmation

### 2) Normal Test (Standard)
```bash
sudo ./shadowscan.sh -t 10.10.10.10 -m full -i normal --authorized -o ./scan_normal
```

### 3) Deep Test (All Checks / Advanced)
```bash
sudo ./shadowscan.sh -t 10.10.10.10 -m full -i deep --authorized -o ./scan_deep
```

### 4) Web-Only Assessment
```bash
./shadowscan.sh -t https://example.com -m web -i deep --authorized -o ./scan_web
```

### 5) Multi-Target Scan
Create a file (`targets.txt`):
```text
192.168.1.10
192.168.1.20
https://app.example.com
```

Run:
```bash
sudo ./shadowscan.sh -L targets.txt -m full -i normal --authorized -o ./scan_multi
```

---

## Command Line Options

```text
-t, --target <host|ip|url>       Target host/IP/domain/URL
-L, --targets-file <file>        File with targets (one per line)
-o, --output <dir>               Output directory
-m, --mode <network|web|full>    Scan mode (default: full)
-i, --intensity <normal|deep>    Test profile (default: normal)
-p, --ports <spec>               top-100 | top-1000 | full | custom (e.g. 1-65535,80,443)
    --rate <n>                   Scan rate hint
    --threads <n>                Web fuzzing threads
-w, --wordlist <file>            Directory brute-force wordlist
    --no-ping                    Treat host as up (-Pn)

    --enable-sqlmap              Enable SQLMap (intrusive, opt-in)
    --enable-brute               Enable cautious brute-force checks (intrusive, opt-in)
    --enable-commix              Enable commix (intrusive, opt-in)
    --enable-dalfox              Enable dalfox active XSS tests (opt-in)

    --disable-wapiti             Disable Wapiti
    --disable-arjun              Disable Arjun parameter discovery
    --disable-crawl              Disable crawl/URL discovery (gau/wayback/katana)

    --skip <phases>              Skip phases: recon,network,enum,web,vuln
    --only <phases>              Run only selected phases
    --config <file.json>         Load config from JSON
    --profile <normal|deep>      Set profile
    --dry-run                    Print planned commands, do not execute
    --resume                     Skip completed tool outputs
    --timeout <sec>              Per-tool timeout (0 = none)
    --max-runtime <min>          Max runtime (0 = unlimited)
    --exclude <list>             Exclusions (report note)
    --format <all|md|html|json>  Report format

-v, --verbose                    Verbose logging
    --authorized                 Confirm written authorization (required for non-interactive use)
    --menu                       Launch interactive menu
-h, --help                       Show help
```

---

## Output Structure

Example output directory:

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
    └── summary.json
```

### Reports
- **`report.md`**: full structured report (scope, methodology, tool inventory, findings, evidence)
- **`report.html`**: browser-viewable report
- **`logs/summary.json`**: machine-readable summary
- **Raw evidence**: each tool output is saved for traceability

---

## Example Workflow (Professional)

1. Confirm written authorization and scope.
2. Run **Normal Test** for baseline visibility.
3. Run **Deep Test** on critical targets/systems.
4. Manually validate findings (reduce false positives).
5. Remediate and re-test.

---

## Notes & Best Practices

- Deep scans can take significantly longer and generate more traffic.
- Use `--dry-run` to review commands before execution.
- Use `--resume` to continue an interrupted assessment in the same output folder.
- Use `--only` / `--skip` for focused retesting.
- Some tools require root/sudo for full functionality.
- Automated scanner output may contain false positives; always verify manually.

---

## Repository Structure

```text
SHADOWSCAN/
├── shadowscan.sh
├── README.md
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

This tool is provided for educational and authorized security testing purposes only.  
The author is not responsible for misuse or damage caused by this tool.

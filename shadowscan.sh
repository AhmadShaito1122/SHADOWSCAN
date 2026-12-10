#!/usr/bin/env bash
# SHADOWSCAN - Advanced Penetration Testing Framework
# (advanced_pentest.sh)
# SHADOWSCAN - Advanced Network & Web Penetration Testing Framework
# Created by: Ahmad Shaito
# FOR AUTHORIZED SECURITY TESTING ONLY.
#
# This script orchestrates multiple industry-standard tools to perform
# reconnaissance, network scanning, service enumeration, web application
# testing, and vulnerability assessment, then consolidates results into
# a structured report.
#
# Usage: sudo ./advanced_pentest.sh -t <target> [options]
# Run with -h for full help.

set -Eeuo pipefail

# =========================
# Metadata
# =========================
VERSION="3.0.0"
TOOL_NAME="SHADOWSCAN"
TOOL_TAGLINE="Advanced Network & Web Penetration Testing Framework"
SCRIPT_NAME="$(basename "$0")"
START_TS="$(date +%Y%m%d_%H%M%S)"
START_EPOCH="$(date +%s)"

# =========================
# Colors
# =========================
if [[ -t 1 ]] && command -v tput >/dev/null 2>&1; then
  RED="$(tput setaf 1)"
  GREEN="$(tput setaf 2)"
  YELLOW="$(tput setaf 3)"
  BLUE="$(tput setaf 4)"
  MAGENTA="$(tput setaf 5)"
  CYAN="$(tput setaf 6)"
  BOLD="$(tput bold)"
  RESET="$(tput sgr0)"
else
  RED="" GREEN="" YELLOW="" BLUE="" MAGENTA="" CYAN="" BOLD="" RESET=""
fi

# =========================
# Defaults
# =========================
TARGET=""
TARGETS_FILE=""
OUTDIR=""
MODE="full"                 # network|web|full
INTENSITY="normal"          # light|normal|deep
PORTS="top-1000"            # top-1000|top-100|full|custom
CUSTOM_PORTS=""
RATE="1000"                 # masscan/nmap rate hint
THREADS="50"
WORDLIST="/usr/share/wordlists/dirb/common.txt"
WORDLIST_BIG="/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt"
DNS_WORDLIST="/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
USERLIST="/usr/share/seclists/Usernames/top-usernames-shortlist.txt"
PASSLIST="/usr/share/wordlists/rockyou.txt"
NUCLEI_TEMPLATES=""
AUTHORIZED="no"
NO_PING="false"
SKIP_EXPLOIT="true"         # safety default: no exploitation/active brute force
ENABLE_SQLMAP="false"       # opt-in (can be intrusive)
ENABLE_BRUTE="false"        # opt-in (can be intrusive/noisy)
ENABLE_COMMIX="false"       # opt-in (intrusive)
ENABLE_DALFOX="false"       # opt-in (active XSS probing)
ENABLE_WAPITI="true"        # web scanner (active but usually moderate)
ENABLE_ARJUN="true"         # parameter discovery
ENABLE_CRAWL="true"         # wayback/gau/katana discovery
SKIP_PHASES=""
ONLY_PHASES=""
DRY_RUN="false"
RESUME="false"
CONFIG_FILE=""
TIMEOUT_PER_TOOL="0"        # seconds, 0 = no timeout wrapper
MAX_RUNTIME="0"             # minutes, 0 = unlimited
EXCLUDE_TARGETS=""
OUT_FORMAT="all"            # all|md|html|json
SAFE_MODE="true"
PROFILE_NAME=""
VERBOSE="false"
PARALLEL="false"
TIMING="-T4"
EXTRA_NMAP_SCRIPTS="default,vuln"
WEB_PORTS="80,81,443,8000,8008,8080,8081,8443,8888,9443,10000,10443,3000,4443,5000,5601,8009,8088,8181,8444,9000,9001,9080,9090,9200,9443,18080"
USER_AGENT="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 SHADOWSCAN/$VERSION"

# Runtime state
declare -a AVAILABLE_TOOLS=()
declare -a MISSING_TOOLS=()
declare -a OPEN_TCP_PORTS=()
declare -a WEB_TARGETS=()
REPORT_MD=""
REPORT_HTML=""
LOG_FILE=""
TARGET_CLEAN=""

# =========================
# Utility functions
# =========================
_log_sink() { if [[ -n "${LOG_FILE:-}" ]]; then tee -a "$LOG_FILE"; else cat; fi; }
log()      { printf '%s[%s]%s %s\n' "$BLUE" "$(date '+%Y-%m-%d %H:%M:%S')" "$RESET" "$*" | _log_sink; }
ok()       { printf '%s[+]%s %s\n' "$GREEN" "$RESET" "$*" | _log_sink; }
warn()     { printf '%s[!]%s %s\n' "$YELLOW" "$RESET" "$*" | _log_sink; }
err()      { printf '%s[-]%s %s\n' "$RED" "$RESET" "$*" | _log_sink; }
section()  { printf '\n%s%s==== %s ====%s\n' "$BOLD" "$CYAN" "$*" "$RESET" | _log_sink; }
debug()    { if [[ "$VERBOSE" == "true" ]]; then printf '%s[DBG]%s %s\n' "$MAGENTA" "$RESET" "$*" | _log_sink; fi; }

die() { err "$*"; exit 1; }

usage() {
  cat <<EOF
${BOLD}${TOOL_NAME}${RESET} v${VERSION} - ${TOOL_TAGLINE}
Created by: Ahmad Shaito

${BOLD}QUICK START${RESET}
  1) Interactive mode (recommended):
       sudo ./${SCRIPT_NAME}

  2) Full scan (authorized target):
       sudo ./${SCRIPT_NAME} -t 10.10.10.10 -m full --profile normal --authorized

  3) Discover attackable devices/machines (authorized subnet/range):
       sudo ./${SCRIPT_NAME} -t 192.168.1.0/24 -m assets --profile normal --authorized

  4) Web app scan:
       sudo ./${SCRIPT_NAME} -t https://example.com -m web --profile deep --authorized

  5) Open the report:
       xdg-open ./pentest_<target>_<timestamp>/report.html

${BOLD}USAGE${RESET}
  sudo ./${SCRIPT_NAME} -t <target> [options]
  sudo ./${SCRIPT_NAME} -L targets.txt [options]
  sudo ./${SCRIPT_NAME} --menu

${BOLD}MAIN OPTIONS${RESET}
  -t, --target <host|ip|url|cidr>  Target host/IP/domain/URL/CIDR
  -L, --targets-file <file>        File with one target per line
  -o, --output <dir>               Output directory (default: ./pentest_<target>_<timestamp>)
  -m, --mode <network|web|full|assets>
                                   full    = recon + network + enum + web + vuln + attackable assets
                                   network = recon + network + enum + vuln + attackable assets
                                   web     = recon + web probe + web scans + vuln checks
                                   assets  = discover devices/machines + rank attackable assets
  -i, --intensity <normal|deep>    Profile (default: normal)
      --profile <normal|deep>      Same as -i
  -p, --ports <spec>               top-100 | top-1000 | full | custom (e.g. 80,443,1-1024)
      --config <file.json>         Load config/profile JSON
      --skip <phases>              Skip: recon,network,enum,web,vuln
      --only <phases>              Run only selected phases
      --dry-run                    Show commands only (no execution)
      --resume                     Reuse completed outputs in same output folder
      --timeout <sec>              Per-tool timeout (0 = none)
      --max-runtime <min>          Max runtime (0 = unlimited)
      --exclude <list>             Exclude hosts/targets (comma-separated)
      --format <all|md|html|json>  Report format (default: all)
      --authorized                 Confirm written authorization (required non-interactive)
      --menu                       Launch interactive setup menu
  -v, --verbose                    Verbose logging
  -h, --help                       Show this help

${BOLD}WEB / SCAN OPTIONS${RESET}
  -w, --wordlist <file>            Directory wordlist
      --dns-wordlist <file>        DNS wordlist
      --nuclei-templates <path>    Custom nuclei templates
      --threads <n>                Web fuzzing threads (default: 50)
      --rate <n>                   Scan/template rate hint (default: 1000)
      --no-ping                    Treat host as up (-Pn)
      --disable-wapiti             Disable Wapiti
      --disable-arjun              Disable Arjun
      --disable-crawl              Disable URL discovery/crawling

${BOLD}INTRUSIVE (AUTHORIZED ONLY, OPT-IN)${RESET}
      --enable-sqlmap              Enable SQLMap
      --enable-brute               Enable cautious brute/auth checks
      --enable-commix              Enable commix command-injection testing
      --enable-dalfox              Enable dalfox active XSS testing

${BOLD}EXAMPLES${RESET}
  sudo ./${SCRIPT_NAME} -t 10.10.10.10 -m full --profile normal --authorized
  sudo ./${SCRIPT_NAME} -t 10.10.10.10 -m full --profile deep --authorized
  sudo ./${SCRIPT_NAME} -t 192.168.1.0/24 -m assets --profile normal --authorized
  sudo ./${SCRIPT_NAME} -t https://example.com -m web --profile deep --authorized
  sudo ./${SCRIPT_NAME} -L targets.txt -m full --profile normal --authorized -o ./scan_multi

${BOLD}OUTPUT${RESET}
  report.html / report.md / logs/ (findings+assets JSON/CSV) / poc/ / recon,network,enum,web,vuln evidence

${BOLD}NOTES${RESET}
  - Authorized testing only. Get written permission before scanning.
  - Missing tools are skipped automatically; use more tools for better coverage.
  - Automated findings may include false positives. Validate manually before reporting.
EOF
}
banner() {
  cat <<'BANNER'
   _____ _    _          _____   ______          _______  _____          _   _ 
  / ____| |  | |   /\   |  __ \ / __ \ \        / / ____|/ ____|   /\   | \ | |
 | (___ | |__| |  /  \  | |  | | |  | \ \  /\  / / (___ | |       /  \  |  \| |
  \___ \|  __  | / /\ \ | |  | | |  | |\ \/  \/ / \___ \| |      / /\ \ | . ` |
  ____) | |  | |/ ____ \| |__| | |__| | \  /\  /  ____) | |____ / ____ \| |\  |
 |_____/|_|  |_/_/    \_\_____/ \____/   \/  \/  |_____/ \_____/_/    \_\_| \_|
                                                                                
BANNER
  printf '%s%s v%s%s\n' "$BOLD" "$TOOL_TAGLINE" "$VERSION" "$RESET"
  printf '%sCreated by: Ahmad Shaito%s\n\n' "$CYAN" "$RESET"
}

# =========================
# Interactive Menu (TUI)
# =========================
show_quick_help() {
  cat <<'HLP'
SHADOWSCAN Quick Help (Authorized Use Only)

1) Choose a target:
   - Single host/IP: 192.168.1.10
   - URL:            https://example.com
   - CIDR/range:     192.168.1.0/24

2) Choose mode:
   - full    : best overall pentest workflow (network + web + vuln + attackable assets)
   - network : infrastructure/services focus + attackable assets
   - web     : web application focus
   - assets  : discover devices/machines and rank attackable assets (new feature)

3) Choose profile:
   - Normal  : faster standard coverage
   - Deep    : broader coverage (all TCP ports, more checks/tools)

4) After scan:
   - Open report.html for the dashboard
   - Review "Top Findings" and "Attackable Assets" first
   - Validate evidence manually before reporting

Tip: For missing tool coverage, run --help and install recommended tools.
HLP
}

interactive_menu() {
  banner
  echo "${BOLD}SHADOWSCAN Interactive Setup${RESET}"
  echo "Configure your assessment (press Enter to accept defaults)."
  read -r -p "Show quick help before setup? (y/N): " _help
  [[ "${_help:-N}" =~ ^[Yy]$ ]] && echo && show_quick_help && echo
  echo

  read -r -p "Load config/profile JSON (path, or leave blank): " CONFIG_FILE
  if [[ -n "$CONFIG_FILE" ]]; then
    load_config
  fi

  read -r -p "Target (IP/host/URL/CIDR) [${TARGET:-none}]: " _t; TARGET="${_t:-$TARGET}"
  read -r -p "Output directory [./shadowscan_<target>_<ts>]: " OUTDIR
  echo "Scan mode: 1) full (network + web + vuln)  2) network  3) web  4) assets (discover devices/machines + attack surface ranking)"
  read -r -p "Select mode [1]: " _m
  case "${_m:-1}" in 2) MODE="network";; 3) MODE="web";; 4) MODE="assets";; *) MODE="full";; esac
  echo
  echo "Test profile:"
  echo "  1) Normal Test  - Standard coverage (top 1000 TCP ports, core service enum,"
  echo "                    standard web scans, nuclei/vuln checks, full report)"
  echo "  2) Deep Test    - DEEP/ALL checks (ALL TCP ports, UDP top 100, extended NSE scripts,"
  echo "                    OSINT/subdomains, crawl+params, nikto/nmap-http/wapiti/nuclei,"
  echo "                    vulners/searchsploit, CMS/SSL enum, advanced tools, full report)"
  read -r -p "Select test profile [1]: " _i
  case "${_i:-1}" in 2) INTENSITY="deep";; *) INTENSITY="normal";; esac
  if [[ "$INTENSITY" == "deep" ]]; then
    ok "Deep Test selected: full-port scan + advanced modules enabled."
  fi
  read -r -p "Ports (top-100/top-1000/full or custom like 1-65535,80,443) [auto]: " _p
  if [[ -n "$_p" ]]; then PORTS="$_p"; else if [[ "$INTENSITY" == "deep" ]]; then PORTS="full"; else PORTS="top-1000"; fi; fi
  read -r -p "Use -Pn (no ping)? (y/N): " _np; [[ "${_np,,}" == "y" ]] && NO_PING="true"
  read -r -p "Dry run (show commands only, no execution)? (y/N): " _dr; [[ "${_dr,,}" == "y" ]] && DRY_RUN="true"
  read -r -p "Resume previous run in same output dir? (y/N): " _rs; [[ "${_rs,,}" == "y" ]] && RESUME="true"
  read -r -p "Per-tool timeout seconds (0 = none) [0]: " _to; TIMEOUT_PER_TOOL="${_to:-$TIMEOUT_PER_TOOL}"

  # Context-aware module prompts
  if [[ "$MODE" == "full" || "$MODE" == "web" ]]; then
    read -r -p "Enable SQLMap (intrusive)? (y/N): " _sq; [[ "${_sq,,}" == "y" ]] && ENABLE_SQLMAP="true"
    read -r -p "Enable commix (intrusive)? (y/N): " _cx; [[ "${_cx,,}" == "y" ]] && ENABLE_COMMIX="true"
    read -r -p "Enable dalfox XSS active tests? (y/N): " _dx; [[ "${_dx,,}" == "y" ]] && ENABLE_DALFOX="true"
    read -r -p "Enable wapiti web scan? (Y/n): " _wp; [[ "${_wp,,}" == "n" ]] && ENABLE_WAPITI="false"
    read -r -p "Enable arjun parameter discovery? (Y/n): " _ar; [[ "${_ar,,}" == "n" ]] && ENABLE_ARJUN="false"
    read -r -p "Enable URL crawl/discovery (gau/wayback/katana)? (Y/n): " _cr; [[ "${_cr,,}" == "n" ]] && ENABLE_CRAWL="false"
  else
    ENABLE_WAPITI="false"; ENABLE_ARJUN="false"; ENABLE_CRAWL="false"; ENABLE_SQLMAP="false"; ENABLE_COMMIX="false"; ENABLE_DALFOX="false"
  fi
  if [[ "$MODE" == "full" || "$MODE" == "network" ]]; then
    read -r -p "Enable brute-force checks (intrusive)? (y/N): " _br; [[ "${_br,,}" == "y" ]] && ENABLE_BRUTE="true"
  else
    ENABLE_BRUTE="false"
  fi

  read -r -p "Verbose output? (y/N): " _vb; [[ "${_vb,,}" == "y" ]] && VERBOSE="true"
  read -r -p "Skip phases (comma-separated: recon,network,enum,web,vuln) [none]: " SKIP_PHASES
  read -r -p "Run only phases (comma-separated) [all]: " ONLY_PHASES

  echo
  echo "${BOLD}Selected configuration:${RESET}"
  echo "  Target:    $TARGET"
  echo "  Mode:      $MODE"
  echo "  Profile:   $INTENSITY"
  echo "  Ports:     $PORTS"
  echo "  Output:    ${OUTDIR:-<auto ./shadowscan_<target>_<ts>>}"
  echo "  No-ping:   $NO_PING | Dry-run: $DRY_RUN | Resume: $RESUME | Timeout: ${TIMEOUT_PER_TOOL}s"
  echo "  SQLMap:    $ENABLE_SQLMAP | Brute: $ENABLE_BRUTE | Commix: $ENABLE_COMMIX | Dalfox: $ENABLE_DALFOX"
  echo "  Wapiti:    $ENABLE_WAPITI | Arjun: $ENABLE_ARJUN | Crawl: $ENABLE_CRAWL"
  echo "  Skip:      ${SKIP_PHASES:-none} | Only: ${ONLY_PHASES:-all}"
  echo

  # Intrusive warning
  if [[ "$ENABLE_SQLMAP" == "true" || "$ENABLE_BRUTE" == "true" || "$ENABLE_COMMIX" == "true" || "$ENABLE_DALFOX" == "true" ]]; then
    warn "Intrusive modules enabled. Ensure scope/authorization explicitly allows them."
  fi

  read -r -p "Do you have WRITTEN AUTHORIZATION to test this target? (type 'yes'): " _auth
  if [[ "${_auth,,}" != "yes" ]]; then
    die "Authorization not confirmed. Exiting."
  fi
  AUTHORIZED="yes"
}

# =========================
# Argument parsing
# =========================
parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -t|--target) TARGET="${2:-}"; shift 2 ;;
      -L|--targets-file) TARGETS_FILE="${2:-}"; shift 2 ;;
      -o|--output) OUTDIR="${2:-}"; shift 2 ;;
      -m|--mode) MODE="${2:-}"; shift 2 ;;
      -i|--intensity) INTENSITY="${2:-}"; shift 2 ;;
      -p|--ports) PORTS="${2:-}"; shift 2 ;;
      --rate) RATE="${2:-}"; shift 2 ;;
      --threads) THREADS="${2:-}"; shift 2 ;;
      -w|--wordlist) WORDLIST="${2:-}"; shift 2 ;;
      --dns-wordlist) DNS_WORDLIST="${2:-}"; shift 2 ;;
      --nuclei-templates) NUCLEI_TEMPLATES="${2:-}"; shift 2 ;;
      --no-ping) NO_PING="true"; shift ;;
      --enable-sqlmap) ENABLE_SQLMAP="true"; shift ;;
      --enable-brute) ENABLE_BRUTE="true"; shift ;;
      --enable-commix) ENABLE_COMMIX="true"; shift ;;
      --enable-dalfox) ENABLE_DALFOX="true"; shift ;;
      --disable-wapiti) ENABLE_WAPITI="false"; shift ;;
      --disable-arjun) ENABLE_ARJUN="false"; shift ;;
      --disable-crawl) ENABLE_CRAWL="false"; shift ;;
      --skip-exploit) SKIP_EXPLOIT="true"; ENABLE_SQLMAP="false"; ENABLE_BRUTE="false"; ENABLE_COMMIX="false"; ENABLE_DALFOX="false"; shift ;;
      --skip) SKIP_PHASES="${2:-}"; shift 2 ;;
      --only) ONLY_PHASES="${2:-}"; shift 2 ;;
      --config) CONFIG_FILE="${2:-}"; shift 2 ;;
      --profile) PROFILE_NAME="${2:-}"; INTENSITY="${2:-}"; shift 2 ;;
      --dry-run) DRY_RUN="true"; shift ;;
      --resume) RESUME="true"; shift ;;
      --timeout) TIMEOUT_PER_TOOL="${2:-0}"; shift 2 ;;
      --max-runtime) MAX_RUNTIME="${2:-0}"; shift 2 ;;
      --exclude) EXCLUDE_TARGETS="${2:-}"; shift 2 ;;
      --format) OUT_FORMAT="${2:-all}"; shift 2 ;;
      --parallel) PARALLEL="true"; shift ;;
      -v|--verbose) VERBOSE="true"; shift ;;
      --authorized) AUTHORIZED="yes"; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "Unknown argument: $1 (use -h for help)" ;;
    esac
  done
}

validate_args() {
  if [[ -z "$TARGET" && -z "$TARGETS_FILE" ]]; then
    usage
    die "A target (-t) or targets file (-L) is required."
  fi
  if [[ -n "$TARGETS_FILE" && ! -f "$TARGETS_FILE" ]]; then
    die "Targets file not found: $TARGETS_FILE"
  fi
  case "$MODE" in network|web|full|assets) ;; *) die "Invalid mode: $MODE (use network|web|full|assets)";; esac
  case "$INTENSITY" in light|normal|deep) ;; *) die "Invalid intensity: $INTENSITY (use light|normal|deep)";; esac

  # Normalize port spec
  case "$PORTS" in
    top-100) PORT_SPEC="--top-ports 100" ;;
    top-1000) PORT_SPEC="--top-ports 1000" ;;
    full) PORT_SPEC="-p-" ;;
    *) PORT_SPEC="-p $PORTS"; CUSTOM_PORTS="$PORTS" ;;
  esac

  # Intensity tuning
  case "$INTENSITY" in
    light)
      THREADS="20"; RATE="300"; TIMING="-T3"
      NMAP_SCRIPTS="default,safe"
      NUCLEI_SEVERITY="critical,high,medium"
      ;;
    normal)
      THREADS="50"; RATE="1000"; TIMING="-T4"
      NMAP_SCRIPTS="default,vuln,safe"
      NUCLEI_SEVERITY="critical,high,medium,low"
      ;;
    deep)
      THREADS="80"; RATE="1500"; TIMING="-T4"
      NMAP_SCRIPTS="default,vuln,discovery,auth,malware,broadcast"
      NUCLEI_SEVERITY="critical,high,medium,low,info,unknown"
      ENABLE_WAPITI="true"
      ENABLE_ARJUN="true"
      ENABLE_CRAWL="true"
      # Deep test: scan all TCP ports unless user explicitly chose a custom port spec
      if [[ "$PORTS" == "top-1000" || "$PORTS" == "top-100" ]]; then
        PORTS="full"
        PORT_SPEC="-p-"
      fi
      ;;
  esac

  if [[ "$MODE" == "web" ]]; then
    NMAP_SCRIPTS="default,http-enum,http-headers,http-methods,http-title,ssl-cert,ssl-enum-ciphers"
  fi
}

# =========================
# Config load/save
# =========================
load_config() {
  [[ -z "$CONFIG_FILE" ]] && return 0
  [[ -f "$CONFIG_FILE" ]] || die "Config file not found: $CONFIG_FILE"
  have python3 || die "python3 is required to load JSON config"
  eval "$(python3 - "$CONFIG_FILE" <<'PY'
import json,sys,shlex
d=json.load(open(sys.argv[1]))
m={
 'target':'TARGET','targets_file':'TARGETS_FILE','output':'OUTDIR','mode':'MODE','intensity':'INTENSITY',
 'ports':'PORTS','rate':'RATE','threads':'THREADS','wordlist':'WORDLIST','no_ping':'NO_PING',
 'enable_sqlmap':'ENABLE_SQLMAP','enable_brute':'ENABLE_BRUTE','enable_commix':'ENABLE_COMMIX',
 'enable_dalfox':'ENABLE_DALFOX','enable_wapiti':'ENABLE_WAPITI','enable_arjun':'ENABLE_ARJUN','enable_crawl':'ENABLE_CRAWL',
 'skip_phases':'SKIP_PHASES','only_phases':'ONLY_PHASES','dry_run':'DRY_RUN','resume':'RESUME',
 'timeout':'TIMEOUT_PER_TOOL','max_runtime':'MAX_RUNTIME','exclude':'EXCLUDE_TARGETS','format':'OUT_FORMAT','authorized':'AUTHORIZED'
}
for k,v in d.items():
    if k in m and v is not None:
        if isinstance(v,bool): val='true' if v else 'false'
        else: val=str(v)
        print(f"{m[k]}={shlex.quote(val)}")
PY
)"
  ok "Loaded config: $CONFIG_FILE"
}

# =========================
# Safety / authorization gate
# =========================
authorization_gate() {
  echo
  printf '%s%sAUTHORIZED USE ONLY%s\n' "$BOLD" "$RED" "$RESET"
  echo "This tool performs active network and application security testing."
  echo "Running it against systems without explicit written permission is illegal and unethical."
  echo
  if [[ "$AUTHORIZED" == "yes" ]]; then
    ok "Authorization confirmed via --authorized flag."
    return 0
  fi

  if [[ ! -t 0 ]]; then
    die "Non-interactive session requires --authorized to confirm written permission."
  fi

  read -r -p "Do you have written authorization to test the target(s)? (type 'yes' to continue): " reply
  if [[ "${reply,,}" != "yes" ]]; then
    die "Authorization not confirmed. Exiting."
  fi
  AUTHORIZED="yes"
  ok "Authorization confirmed."
}

# =========================
# Environment / dependencies
# =========================
have() { command -v "$1" >/dev/null 2>&1; }

check_dependencies() {
  section "Dependency Check"
  local tools=(
    # core
    nmap curl wget dig whois host nslookup jq python3 python xsltproc
    # recon / osint
    theHarvester amass subfinder assetfinder sublist3r dnsenum fierce dnsrecon dnsmap
    httpx httprobe aquatone gowitness eyewitness
    # web discovery / scanning
    whatweb wafw00f nikto gobuster ffuf dirsearch dirb feroxbuster wfuzz
    nuclei sqlmap wapiti wapiti-getcookie dalfox xsstrike commix arjun paramspider
    katana gau waybackurls hakrawler gospider
    # ssl
    sslscan testssl sslyze ssl-cert
    # smb / windows
    smbclient smbmap enum4linux enum4linux-ng rpcclient nmblookup nbtscan netexec crackmapexec
    # snmp
    snmpwalk onesixtyone snmp-check
    # other services
    ftp ssh hydra medusa ncrack ldapsearch smtp-user-enum ike-scan rpcinfo showmount
    # vuln / exploit research
    searchsploit msfconsole msfvenom
    # scanners / cms
    wpscan droopescan joomscan
    # AD / internal / API / evidence
    netexec nxc ldapdomaindump kerbrute certipy-ad bloodhound-python impacket-secretsdump
    dnsx kiterunner kr jwt_tool gowitness eyewitness aquatone
    # port scanners
    masscan rustscan naabu unicornscan
    # reporting / utility
    wkhtmltopdf chromium-browser xsltproc trivy grype
  )

  for t in "${tools[@]}"; do
    if have "$t"; then
      AVAILABLE_TOOLS+=("$t")
      debug "found: $t"
    else
      MISSING_TOOLS+=("$t")
    fi
  done

  ok "Available tools: ${#AVAILABLE_TOOLS[@]}"
  if [[ ${#MISSING_TOOLS[@]} -gt 0 ]]; then
    warn "Missing tools (will be skipped): ${MISSING_TOOLS[*]}"
    warn "On Kali, install missing tools with: sudo apt update && sudo apt install <tool>"
  fi

  # Minimum required
  if ! have nmap && ! have curl; then
    die "Neither nmap nor curl found. Install at least basic tooling before running."
  fi
}

# =========================
# Setup
# =========================
sanitize_name() {
  echo "$1" | sed -E 's#https?://##g; s#[/:?&=]+#_#g; s#[^A-Za-z0-9._-]#_#g; s#_+#_#g; s#^_+|_+$##g' | cut -c1-80
}

setup_workspace() {
  local base_name
  if [[ -n "$TARGET" ]]; then
    base_name="$(sanitize_name "$TARGET")"
  else
    base_name="multi_target"
  fi
  TARGET_CLEAN="$base_name"

  if [[ -z "$OUTDIR" ]]; then
    OUTDIR="./shadowscan_${base_name}_${START_TS}"
  fi

  mkdir -p "$OUTDIR"/{recon,network,web,vuln,enum,logs,screenshots,evidence}
  LOG_FILE="$OUTDIR/logs/pentest.log"
  REPORT_MD="$OUTDIR/report.md"
  REPORT_HTML="$OUTDIR/report.html"
  : > "$LOG_FILE"

  # Save run metadata
  {
    echo "version=$VERSION"
    echo "start=$(date -Iseconds)"
    echo "target=${TARGET:-$TARGETS_FILE}"
    echo "mode=$MODE"
    echo "intensity=$INTENSITY"
    echo "ports=$PORTS"
    echo "authorized=$AUTHORIZED"
    echo "user=$(whoami)"
    echo "host=$(hostname 2>/dev/null || echo unknown)"
    echo "pwd=$(pwd)"
  } > "$OUTDIR/logs/run.meta"

  # Save machine-readable config
  if have python3; then
    python3 - "$OUTDIR/logs/config.json" <<PYCFG
import json,sys
cfg = {
  "tool": "SHADOWSCAN",
  "version": "${VERSION}",
  "created_by": "Ahmad Shaito",
  "target": "${TARGET:-$TARGETS_FILE}",
  "mode": "$MODE",
  "intensity": "$INTENSITY",
  "ports": "$PORTS",
  "no_ping": "$NO_PING",
  "sqlmap": "$ENABLE_SQLMAP",
  "brute": "$ENABLE_BRUTE",
  "commix": "$ENABLE_COMMIX",
  "dalfox": "$ENABLE_DALFOX",
  "wapiti": "$ENABLE_WAPITI",
  "arjun": "$ENABLE_ARJUN",
  "crawl": "$ENABLE_CRAWL",
  "skip_phases": "$SKIP_PHASES",
  "only_phases": "$ONLY_PHASES",
}
open(sys.argv[1],'w').write(json.dumps(cfg, indent=2))
PYCFG
  fi

  ok "Output directory: $OUTDIR"
  ok "Log file: $LOG_FILE"
}

# =========================
# Reporting helpers
# =========================
report_init() {
  cat > "$REPORT_MD" <<EOF
# SHADOWSCAN Penetration Test Report

**Generated:** $(date -Iseconds)  
**Tool:** SHADOWSCAN (${SCRIPT_NAME}) v${VERSION}  
**Created by:** Ahmad Shaito  
**Operator:** $(whoami)@$(hostname 2>/dev/null || echo unknown)  
**Target:** \`${TARGET:-$TARGETS_FILE}\`  
**Mode:** ${MODE}  
**Test profile:** ${INTENSITY^^} TEST  
**Port spec:** ${PORTS}  
**Authorization confirmed:** ${AUTHORIZED}

---

## Executive Summary

> This report was generated from automated reconnaissance and scanning activities. Findings must be manually validated before being reported as confirmed vulnerabilities. Automated scanners can produce false positives.

- **Scope:** ${TARGET:-$TARGETS_FILE}
- **Start time:** $(date -Iseconds)
- **Status:** In progress

## Scope & Rules of Engagement

- Testing was performed only after authorization confirmation.
- Intrusive modules enabled: SQLMap=${ENABLE_SQLMAP}, Brute=${ENABLE_BRUTE}, Commix=${ENABLE_COMMIX}, Dalfox=${ENABLE_DALFOX}
- Rate/timing: ${TIMING}, rate hint=${RATE}, threads=${THREADS}
- Wordlist: ${WORDLIST}

## Methodology (Automated)

1. **Reconnaissance** - WHOIS/DNS/headers/tech fingerprinting/subdomain & OSINT collection.
2. **Network Scanning** - TCP/UDP port discovery, service/version detection, NSE scripts.
3. **Service Enumeration** - Protocol-specific enumeration (SMB/FTP/SMTP/SNMP/LDAP/RDP/DB/etc.).
4. **Web Application Testing** - crawling, directory discovery, vulnerability scanning, TLS checks, CMS checks.
5. **Vulnerability Assessment** - vuln scripts, nuclei/searchsploit correlation, indicator extraction.
6. **Reporting** - consolidated Markdown/HTML report with evidence paths and auto-extracted highlights.

---

EOF
}

report_append() {
  # $1 = markdown content
  printf '%b\n' "$1" >> "$REPORT_MD"
}

report_section_file() {
  # $1 = title, $2 = file path, $3 = language hint (optional)
  local title="$1" file="$2" lang="${3:-text}"
  if [[ -f "$file" && -s "$file" ]]; then
    local lines
    lines=$(wc -l < "$file" | tr -d ' ')
    local max_lines=300
    report_append "### ${title}\n"
    report_append "_Source: \`$(realpath --relative-to="$OUTDIR" "$file" 2>/dev/null || echo "$file")\` (${lines} lines)_\n"
    report_append '```'"${lang}"
    if [[ "$lines" -gt "$max_lines" ]]; then
      head -n "$max_lines" "$file" >> "$REPORT_MD"
      printf '\n... [truncated, see full file: %s] ...\n' "$file" >> "$REPORT_MD"
    else
      cat "$file" >> "$REPORT_MD"
    fi
    report_append '```'
    report_append ""
  else
    report_append "### ${title}\n\n_No output produced or tool not available._\n"
  fi
}

report_finalize() {
  local end_epoch end_ts duration
  end_epoch="$(date +%s)"
  end_ts="$(date -Iseconds)"
  duration=$((end_epoch - START_EPOCH))

  # --- Metrics / summary ---
  local open_ports_count web_targets_count nuclei_critical nuclei_high nuclei_medium nuclei_low nuclei_info
  open_ports_count="${#OPEN_TCP_PORTS[@]}"
  web_targets_count="${#WEB_TARGETS[@]}"
  nuclei_critical=$(grep -RIn "\[critical\]" "$OUTDIR"/web "$OUTDIR"/vuln 2>/dev/null | wc -l | tr -d ' ' || echo 0)
  nuclei_high=$(grep -RIn "\[high\]" "$OUTDIR"/web "$OUTDIR"/vuln 2>/dev/null | wc -l | tr -d ' ' || echo 0)
  nuclei_medium=$(grep -RIn "\[medium\]" "$OUTDIR"/web "$OUTDIR"/vuln 2>/dev/null | wc -l | tr -d ' ' || echo 0)
  nuclei_low=$(grep -RIn "\[low\]" "$OUTDIR"/web "$OUTDIR"/vuln 2>/dev/null | wc -l | tr -d ' ' || echo 0)
  nuclei_info=$(grep -RIn "\[info\]" "$OUTDIR"/web "$OUTDIR"/vuln 2>/dev/null | wc -l | tr -d ' ' || echo 0)

  local risk_posture="Low"
  if [[ "$nuclei_critical" -gt 0 ]]; then risk_posture="Critical"
  elif [[ "$nuclei_high" -gt 0 ]]; then risk_posture="High"
  elif [[ "$nuclei_medium" -gt 0 ]]; then risk_posture="Medium"
  elif [[ "$nuclei_low" -gt 0 ]]; then risk_posture="Low/Informational"; fi

  report_append "\n---\n## Executive Summary (Automated)\n"
  report_append "**Overall risk posture (automated indicator):** ${risk_posture}\n"
  report_append "This report was generated from an authorized SHADOWSCAN assessment workflow. Findings below are based on automated tool output, parsed evidence, and correlation heuristics. A professional pentester should manually validate exploitability, impact, and business context before final reporting.\n"
  report_append "| Metric | Value |"
  report_append "|---|---:|"
  report_append "| Target | \`${TARGET_HOST:-$TARGET}\` |"
  report_append "| Resolved IP | \`${TARGET_IP:-N/A}\` |"
  report_append "| Mode / Profile | \`${MODE}\` / \`${INTENSITY}\` |"
  report_append "| Open TCP ports (parsed) | ${open_ports_count} |"
  report_append "| Web targets scanned | ${web_targets_count} |"
  report_append "| Nuclei [critical] line matches | ${nuclei_critical} |"
  report_append "| Nuclei [high] line matches | ${nuclei_high} |"
  report_append "| Nuclei [medium] line matches | ${nuclei_medium} |"
  report_append "| Nuclei [low] line matches | ${nuclei_low} |"
  report_append "| Nuclei [info] line matches | ${nuclei_info} |"
  report_append "| Scan duration (seconds) | ${duration} |"
  report_append ""
  report_append "> Counts are automated pattern matches and may include false positives/duplicates. Manual validation is required."

  report_append "\n## Scope & Methodology\n"
  report_append "- **Scope:** ${TARGET_HOST:-$TARGET} (authorized testing only)\n- **Mode/Profile:** ${MODE} / ${INTENSITY}\n- **Approach:** Reconnaissance → Scanning → Enumeration → Web Testing → Vulnerability Assessment → Attackable Asset Ranking → Reporting\n- **Evidence:** Raw tool outputs saved under scan folders; normalized findings and assets exported under \`logs/\`.\n"
  report_append "\n## Risk Rating (Guidance)\n"
  report_append "| Rating | Meaning |"
  report_append "|---|---|"
  report_append "| Critical | Immediate compromise likely / high business impact |"
  report_append "| High | Serious weakness, likely exploitable with realistic effort |"
  report_append "| Medium | Exploitable or impactful under certain conditions |"
  report_append "| Low | Limited impact or harder to exploit |"
  report_append "| Info | Observation for hardening / attack-surface awareness |"

  report_append "\n## Key Findings (Auto-Extracted)\n"
  report_append "High-signal lines extracted from tool outputs (review and validate):\n"
  {
    echo '```text'
    if command -v grep >/dev/null 2>&1; then
      grep -RInE "VULNERABLE|\\[critical\\]|\\[high\\]|\\[medium\\]|SQL injection|XSS|Cross-Site Scripting|Remote Code Execution|RCE|Command Injection|LFI|RFI|SSRF|XXE|CSRF|Open redirect|Directory listing|default credentials|anonymous login|weak cipher|expired|self-signed|CVE-[0-9]{4}-[0-9]+" \
        "$OUTDIR"/network "$OUTDIR"/web "$OUTDIR"/vuln "$OUTDIR"/enum "$OUTDIR"/recon 2>/dev/null | \
        sed 's#'"$OUTDIR"'/##g' | head -n 200 || echo "No high-signal pattern matches found by quick grep."
    else
      echo "grep not available."
    fi
    echo '```'
  } >> "$REPORT_MD"

  report_append "\n## Open Services (from Nmap)\n"
  if [[ -f "$OUTDIR/network/nmap_services.nmap" ]]; then
    report_section_file "Nmap Services Summary" "$OUTDIR/network/nmap_services.nmap"
  elif [[ -f "$OUTDIR/network/nmap_web_ports.nmap" ]]; then
    report_section_file "Nmap Web Ports Summary" "$OUTDIR/network/nmap_web_ports.nmap"
  else
    report_append "_No nmap service summary available._\n"
  fi

  report_append "\n## Recommendations (Prioritized)\n"
  report_append "1. **Validate Critical/High findings first** (manual PoC, impact, exploitability, business context)."
  report_append "2. **Patch/upgrade exposed vulnerable services** and remove unsupported software/CVEs."
  report_append "3. **Reduce attack surface**: close unnecessary ports/services, restrict admin interfaces, segment networks."
  report_append "4. **Harden authentication/access**: MFA, strong passwords, disable anonymous/default logins, least privilege."
  report_append "5. **Fix web weaknesses**: input validation, output encoding, CSRF protections, secure headers, TLS hardening."
  report_append "6. **Monitor & retest**: central logging/SIEM alerts, WAF/EDR tuning, and retest after remediation."

  report_append "\n## Pentester Validation Checklist\n"
  report_append "- [ ] Confirm scope and authorization for every tested asset"
  report_append "- [ ] Validate top findings manually (PoC + screenshot/request-response evidence)"
  report_append "- [ ] Mark false positives and retest candidates in the HTML report"
  report_append "- [ ] Map confirmed findings to CVSS/CWE/OWASP and business impact"
  report_append "- [ ] Provide remediation plan and retest window"

  report_append "\n## Artifacts\n"
  report_append "\n| Type | Path | Size |"
  report_append "|------|------|-----:|"
  while IFS= read -r f; do
    local rel size
    rel="$(realpath --relative-to="$OUTDIR" "$f" 2>/dev/null || echo "$f")"
    size=$(du -h "$f" 2>/dev/null | awk '{print $1}')
    report_append "| file | \`$rel\` | $size |"
  done < <(find "$OUTDIR" -type f \( -name '*.txt' -o -name '*.xml' -o -name '*.nmap' -o -name '*.gnmap' -o -name '*.json' -o -name '*.md' -o -name '*.csv' -o -name '*.html' \) | sort | head -n 300)

  # Normalized findings export (correlation + confidence scoring)
  if have python3; then
    python3 - "$OUTDIR" "$OUTDIR/logs/findings.json" "$OUTDIR/logs/findings.csv" "$OUTDIR/logs/findings-confirmed.json" "$OUTDIR/logs/findings-confirmed.csv" "$TARGET_HOST" <<'PY'
import sys, os, re, json, csv, hashlib
outdir, jpath, cpath, jcpath, ccpath, target = sys.argv[1:7]
patterns = [
  ('critical', re.compile(r'\[critical\]|CRITICAL|Remote Code Execution|\bRCE\b|unauthenticated.*rce|command injection', re.I)),
  ('high', re.compile(r'\[high\]|HIGH|SQL injection|sqli|\bLFI\b|\bRFI\b|\bSSRF\b|\bXXE\b|idorr|auth bypass|privilege escalation', re.I)),
  ('medium', re.compile(r'\[medium\]|MEDIUM|Cross-Site Scripting|\bXSS\b|CSRF|Open redirect|Directory listing|clickjacking|cors', re.I)),
  ('low', re.compile(r'\[low\]|LOW|weak cipher|self-signed|expired certificate|missing security header|deprecated', re.I)),
  ('info', re.compile(r'\[info\]|INFO|CVE-\d{4}-\d+|open port|http/\d|server:|x-powered-by', re.I)),
]
title_rules = [
  ('SQL Injection', re.compile(r'sql injection|sqli', re.I)),
  ('Cross-Site Scripting (XSS)', re.compile(r'xss|cross-site scripting', re.I)),
  ('Remote Code Execution / Command Injection', re.compile(r'rce|remote code execution|command injection', re.I)),
  ('Local/Remote File Inclusion', re.compile(r'\bLFI\b|\bRFI\b|file inclusion', re.I)),
  ('SSRF', re.compile(r'\bSSRF\b|server-side request forgery', re.I)),
  ('XXE', re.compile(r'\bXXE\b|xml external entity', re.I)),
  ('Open Redirect', re.compile(r'open redirect', re.I)),
  ('CSRF', re.compile(r'\bCSRF\b', re.I)),
  ('Directory Listing / Info Exposure', re.compile(r'directory listing|index of /', re.I)),
  ('Weak TLS / Certificate Issue', re.compile(r'weak cipher|ssl|tls|certificate|self-signed|expired', re.I)),
  ('Missing Security Header', re.compile(r'missing security header|content-security-policy|x-frame-options|strict-transport-security', re.I)),
  ('Known CVE / Vulnerable Version', re.compile(r'CVE-\d{4}-\d+|vulnerable', re.I)),
  ('Service Exposure / Misconfiguration', re.compile(r'anonymous|default credential|default login|exposed|misconfig', re.I)),
]
def mk_title(line):
    for t,rx in title_rules:
        if rx.search(line): return t
    return 'Potential Security Finding'
def confidence_for(sev, line, src):
    l=line.lower(); s=src.lower()
    strong = any(x in l for x in ['cve-', 'vulnerable', 'sql injection', 'xss', 'rce', 'command injection', 'default login', 'anonymous login', 'weak cipher', 'directory listing'])
    from_scanner = any(x in s for x in ['nuclei', 'sqlmap', 'dalfox', 'testssl', 'nikto', 'wapiti', 'nmap_vuln', 'vulners'])
    if strong and from_scanner and sev in ('critical','high','medium'):
        return 'Likely'
    if strong and sev in ('critical','high'):
        return 'Likely'
    if from_scanner and sev in ('critical','high','medium'):
        return 'Likely'
    return 'Needs Review'
def refs(line):
    out=[]
    for c in re.findall(r'CVE-\d{4}-\d+', line, re.I):
        out.append(c.upper())
    return ', '.join(sorted(set(out)))

def add_finding(sev,title,asset,source,line_no,evidence,reference='',confidence=None,status='Needs Review',poc_hint='',endpoint=''):
    sev=(sev or 'info').lower()
    if sev not in ('critical','high','medium','low','info'): sev='info'
    title=(title or 'Potential Security Finding').strip()[:180]
    evidence=(evidence or '').strip()[:700]
    source=str(source)
    asset=str(asset or target)
    reference=reference or refs(evidence)
    if confidence is None:
        confidence=confidence_for(sev, evidence, source)
    # validation/dedupe key: asset + endpoint/port + vuln + signature
    sig_src = endpoint or (re.search(r'https?://[^\s"\']+', evidence).group(0) if re.search(r'https?://[^\s"\']+', evidence) else '')
    key=(sev.lower(), title.lower(), asset.lower(), sig_src.lower(), evidence[:160].lower())
    if key in seen: return
    seen.add(key)
    fid=hashlib.sha1((asset+'|'+sev+'|'+title+'|'+source+'|'+sig_src+'|'+evidence[:160]).encode(errors='ignore')).hexdigest()[:10]
    if not poc_hint:
        murl = re.search(r'https?://[^\s"\']+', evidence)
        if murl:
            poc_hint = f"curl -i -k '{murl.group(0)}'"
        elif reference:
            poc_hint = "Validate version/config and confirm CVE applicability manually"
    findings.append({
        "id": fid, "severity": sev, "confidence": confidence, "title": title,
        "asset": asset, "endpoint": sig_src, "source": source, "line": line_no,
        "evidence": evidence, "references": reference, "status": status, "poc_hint": poc_hint
    })

seen=set(); findings=[]

# --- Structured parsing: Nuclei JSON/JSONL ---
for root,_,files in os.walk(outdir):
    for fn in files:
        p=os.path.join(root,fn); rel=os.path.relpath(p,outdir)
        if rel.startswith('logs/'): continue
        if fn.endswith('.json') and 'nuclei' in fn.lower():
            try:
                txt=open(p,errors='ignore').read().strip()
                if not txt: continue
                items=[]
                if txt.startswith('['):
                    items=json.loads(txt)
                else:
                    for ln in txt.splitlines():
                        ln=ln.strip()
                        if ln.startswith('{') and ln.endswith('}'):
                            try: items.append(json.loads(ln))
                            except Exception: pass
                for it in items:
                    info=it.get('info',{}) if isinstance(it,dict) else {}
                    sev=(info.get('severity') or it.get('severity') or 'info').lower()
                    name=info.get('name') or it.get('template-id') or 'Nuclei Finding'
                    matched=it.get('matched-at') or it.get('host') or it.get('url') or target
                    cves=[]
                    clas=info.get('classification',{}) if isinstance(info,dict) else {}
                    cve=clas.get('cve-id')
                    if isinstance(cve,list): cves+=cve
                    elif isinstance(cve,str) and cve: cves.append(cve)
                    for m in re.findall(r'CVE-\d{4}-\d+', json.dumps(it)[:5000], re.I): cves.append(m.upper())
                    ref=', '.join(sorted(set([x.upper() for x in cves])))
                    extr=[]
                    for k in ('extracted-results','curl-command','matcher-name'):
                        v=it.get(k)
                        if isinstance(v,list): extr += [str(x) for x in v[:3]]
                        elif v: extr.append(str(v))
                    ev=' | '.join([str(matched)] + extr)[:700]
                    conf='Likely' if sev in ('critical','high','medium') else 'Needs Review'
                    add_finding(sev,name,str(matched),rel,1,ev,ref,conf,'Needs Review', (extr[0] if extr and str(extr[0]).startswith('curl') else f"curl -i -k '{matched}'"), str(matched))
            except Exception:
                pass

# --- Structured parsing: Nmap XML ---
for root,_,files in os.walk(outdir):
    for fn in files:
        if not fn.endswith('.xml'): continue
        p=os.path.join(root,fn); rel=os.path.relpath(p,outdir)
        if rel.startswith('logs/'): continue
        try:
            import xml.etree.ElementTree as ET
            tree=ET.parse(p)
            for host in tree.findall('.//host'):
                addr=host.find("address[@addrtype='ipv4']")
                if addr is None: addr=host.find('address')
                ip=addr.get('addr') if addr is not None else target
                for port in host.findall('.//port'):
                    st=port.find('state')
                    if st is None or st.get('state') not in ('open','open|filtered'): continue
                    portid=port.get('portid',''); proto=port.get('protocol','tcp')
                    svc=port.find('service'); svcname=(svc.get('name') if svc is not None else '') or ''
                    prod=(svc.get('product') if svc is not None else '') or ''
                    ver=(svc.get('version') if svc is not None else '') or ''
                    banner=' '.join(x for x in [svcname,prod,ver] if x).strip()
                    endpoint=f"{ip}:{portid}/{proto}"
                    # script outputs (vuln/vulners)
                    for sc in port.findall('script'):
                        sid=sc.get('id','')
                        outtxt=(sc.get('output') or '').strip()
                        if not outtxt: continue
                        blob=(sid+' '+outtxt)
                        l=blob.lower()
                        sev='info'
                        if any(x in l for x in ['vulnerable','cve-','rce','command injection','sql injection','xss','authentication bypass']): sev='high'
                        if any(x in l for x in ['critical','remote code execution']): sev='critical'
                        if 'not vulnerable' in l or 'no vulnerabilities' in l: continue
                        title=f"Nmap Script: {sid}" if sid else 'Nmap Script Finding'
                        if 'http-' in sid or 'ssl-' in sid or 'tls-' in sid:
                            title = f"Service Script Finding ({sid})"
                        cves=', '.join(sorted(set(re.findall(r'CVE-\d{4}-\d+', blob, re.I))))
                        conf='Likely' if (cves or 'vulnerable' in l) else 'Needs Review'
                        hint=f"nmap -sV --script {sid} -p {portid} {ip}" if sid else f"nmap -sV -p {portid} {ip}"
                        add_finding(sev,title,ip,rel,1,f"{endpoint} {banner} :: {outtxt[:500]}",cves,conf,'Needs Review',hint,endpoint)
                    # exposure heuristics from open risky services
                    risky={'21':'FTP','23':'Telnet','445':'SMB','3389':'RDP','5900':'VNC','6379':'Redis','27017':'MongoDB','9200':'Elasticsearch','2375':'Docker API','3306':'MySQL','1433':'MSSQL'}
                    if portid in risky:
                        add_finding('medium', f"Exposed {risky[portid]} Service", ip, rel, 1, f"{endpoint} open {banner}", '', 'Likely', 'Needs Review', f"nmap -sV -p {portid} --script safe,default {ip}", endpoint)
        except Exception:
            pass

# --- Fallback grep/text parsing (broad coverage) ---
for root,_,files in os.walk(outdir):
    for fn in files:
        if not fn.endswith(('.txt','.nmap','.json','.md','.csv','.xml','.log')): continue
        p=os.path.join(root,fn)
        rel=os.path.relpath(p,outdir)
        if rel.startswith('logs/findings'): continue
        # skip huge nuclei json already parsed structurally
        if fn.lower().endswith('.json') and 'nuclei' in fn.lower(): continue
        try:
            with open(p,errors='ignore') as f:
                for i,line in enumerate(f,1):
                    line=line.strip()
                    if not line or len(line)>600: continue
                    if line.startswith('### COMMAND:') or line.startswith('### START:') or line.startswith('### END:'): continue
                    sev=None
                    for s,rx in patterns:
                        if rx.search(line): sev=s; break
                    if not sev: continue
                    title=mk_title(line)
                    conf=confidence_for(sev,line,rel)
                    refv=refs(line)
                    murl = re.search(r'https?://[^\s"\']+', line)
                    endpoint=murl.group(0) if murl else ''
                    poc_hint = f"curl -i -k '{endpoint}'" if endpoint else ("Validate version/CVE with nmap vulners + manual PoC check" if refv else '')
                    add_finding(sev,title,target,rel,i,line,refv,conf,'Needs Review',poc_hint,endpoint)
        except Exception:
            pass
# correlation: boost confidence when same title+severity appears in multiple sources
by_sig={}
for f in findings:
    sig=(f['severity'], f['title'], f['asset'])
    by_sig.setdefault(sig,set()).add(f['source'])
for f in findings:
    if len(by_sig.get((f['severity'],f['title'],f['asset']),set())) >= 2 and f['confidence'] == 'Needs Review':
        f['confidence'] = 'Likely'
    if len(by_sig.get((f['severity'],f['title'],f['asset']),set())) >= 3 and f['severity'] in ('critical','high'):
        f['confidence'] = 'Likely'
# simple dedupe/prioritization
order={'critical':0,'high':1,'medium':2,'low':3,'info':4}
corder={'Confirmed':0,'Likely':1,'Needs Review':2}
findings.sort(key=lambda x:(order.get(x['severity'],9), corder.get(x['confidence'],9), x['title'], x['source']))
# Save PoC/evidence snippets for top findings
pocdir=os.path.join(outdir,'poc')
os.makedirs(pocdir, exist_ok=True)
for idx,f in enumerate([x for x in findings if x.get('severity') in ('critical','high','medium')][:100],1):
    name=f"{idx:03d}_{f['severity']}_{f['id']}.txt"
    with open(os.path.join(pocdir,name),'w',errors='ignore') as pf:
        pf.write(f"ID: {f['id']}\nTitle: {f['title']}\nSeverity: {f['severity']}\nConfidence: {f['confidence']}\nAsset: {f['asset']}\nEndpoint: {f.get('endpoint','')}\nSource: {f['source']}:{f['line']}\nReferences: {f.get('references','')}\nStatus: {f.get('status','')}\nPoC hint: {f.get('poc_hint','')}\n\nEvidence:\n{f.get('evidence','')}\n")
open(jpath,'w').write(json.dumps({"count":len(findings),"target":target,"findings":findings}, indent=2))
with open(cpath,'w',newline='') as f:
    w=csv.DictWriter(f, fieldnames=["id","severity","confidence","title","asset","endpoint","source","line","evidence","references","status","poc_hint"])
    w.writeheader(); w.writerows(findings)
confirmed=[x for x in findings if x.get('confidence') in ('Confirmed','Likely') and x.get('severity') in ('critical','high','medium')]
open(jcpath,'w').write(json.dumps({"count":len(confirmed),"target":target,"findings":confirmed}, indent=2))
with open(ccpath,'w',newline='') as f:
    w=csv.DictWriter(f, fieldnames=["id","severity","confidence","title","asset","endpoint","source","line","evidence","references","status","poc_hint"])
    w.writeheader(); w.writerows(confirmed)
print(jpath)
PY
    ok "Findings export: $OUTDIR/logs/findings.json / findings.csv (+ confirmed subset)"
  fi

  # JSON summary
  if have python3; then
    python3 - "$OUTDIR/logs/summary.json" "$TARGET_HOST" "$TARGET_IP" "$open_ports_count" "$web_targets_count" "$duration" "$MODE" "$INTENSITY" <<'PY'
import json,sys
out=sys.argv[1]
obj={
  "target_host": sys.argv[2],
  "target_ip": sys.argv[3],
  "open_tcp_ports_count": int(sys.argv[4]),
  "web_targets_count": int(sys.argv[5]),
  "duration_seconds": int(sys.argv[6]),
  "mode": sys.argv[7],
  "intensity": sys.argv[8],
}
open(out,'w').write(json.dumps(obj, indent=2))
print(out)
PY
    ok "JSON summary: $OUTDIR/logs/summary.json"
  fi

  # Build HTML report if possible (improved dashboard)
  if have python3; then
    python3 - "$REPORT_MD" "$REPORT_HTML" "$OUTDIR/logs/findings.json" "$OUTDIR/logs/summary.json" "$TARGET_HOST" "$TARGET_IP" "$MODE" "$INTENSITY" "$duration" "$open_ports_count" "$web_targets_count" <<'PY'
import sys, html, pathlib, json, re, os
md_path, html_path, findings_path, summary_path = sys.argv[1:5]
target_host, target_ip, mode, intensity, duration, open_ports, web_targets = sys.argv[5:12]
md = pathlib.Path(md_path).read_text(errors='ignore')
escaped = html.escape(md)

findings=[]
if os.path.exists(findings_path):
    try:
        data=json.loads(pathlib.Path(findings_path).read_text(errors='ignore'))
        findings=data.get('findings',[]) if isinstance(data,dict) else []
    except Exception:
        findings=[]

counts={'critical':0,'high':0,'medium':0,'low':0,'info':0}
for f in findings:
    sev=str(f.get('severity','info')).lower()
    counts[sev]=counts.get(sev,0)+1

def esc(x): return html.escape(str(x))

# Top findings (critical/high/medium likely)
top=[]
for f in findings:
    if str(f.get('severity','')).lower() in ('critical','high','medium'):
        top.append(f)
    if len(top)>=15: break
if not top:
    top=findings[:10]

def row_for(f, include_details=True):
    sev=esc(str(f.get('severity','info')).lower())
    conf=esc(str(f.get('confidence','Needs Review')))
    title=esc(str(f.get('title','Potential Security Finding')))
    asset=esc(str(f.get('asset',target_host)))
    src=esc(str(f.get('source','')))
    line=esc(str(f.get('line','')))
    ev=esc(str(f.get('evidence','')))
    refs=esc(str(f.get('references','')))
    status=esc(str(f.get('status','Needs Review')))
    fid=esc(str(f.get('id','')))
    poc=esc(str(f.get('poc_hint','')))
    details = ''
    if include_details:
        details = "<details><summary>Evidence / PoC</summary><div class='evbox'><b>ID:</b> "+fid+"<br><b>Status:</b> <span class='statusval'>"+status+"</span><br><b>References:</b> "+(refs or '-')+"<br><b>Source:</b> "+src+":"+line+"<br><b>PoC hint:</b> <code>"+(poc or '-')+"</code><br><pre>"+ev+"</pre></div></details>"
    actions = "<select class='statussel' data-id='"+fid+"' onchange=\"updateStatus(this)\"><option "+('selected' if status=='Needs Review' else '')+">Needs Review</option><option "+('selected' if status=='Confirmed' else '')+">Confirmed</option><option "+('selected' if status=='False Positive' else '')+">False Positive</option><option "+('selected' if status=='Needs Retest' else '')+">Needs Retest</option></select>"
    return "<tr data-id='"+fid+"'><td><span class='badge "+sev+"'>"+sev.upper()+"</span></td><td><span class='pill'>"+conf+"</span></td><td><b>"+title+"</b><div class='small'>"+asset+"</div></td><td>"+src+"</td><td>"+(refs or '-')+"</td><td>"+actions+"</td><td>"+details+"</td></tr>"

findings_rows = "\n".join(row_for(f) for f in findings) if findings else "<tr><td colspan='6'>No auto-extracted findings.</td></tr>"
top_rows = "\n".join(row_for(f) for f in top) if top else "<tr><td colspan='6'>No top findings extracted.</td></tr>"

# artifacts
art_rows=[]
root = str(pathlib.Path(md_path).parent)
for dirpath,_,files in os.walk(root):
    for fn in sorted(files):
        p=os.path.join(dirpath,fn)
        rel=os.path.relpath(p,root)
        if not re.search(r'\.(txt|xml|nmap|gnmap|json|md|csv|html|png|jpg|jpeg)$', fn): continue
        try: size=os.path.getsize(p)
        except Exception: size=0
        art_rows.append((rel,size))
art_rows=art_rows[:5000]
art_html = "\n".join("<tr><td>"+esc(r)+"</td><td>"+str(s)+"</td></tr>" for r,s in art_rows) or "<tr><td colspan='2'>No artifacts.</td></tr>"

# screenshots gallery
shots=[]
for dirpath,_,files in os.walk(root):
    for fn in sorted(files):
        if re.search(r'\.(png|jpg|jpeg)$', fn, re.I):
            p=os.path.join(dirpath,fn)
            rel=os.path.relpath(p,root)
            shots.append(rel)
shots=shots[:200]
if shots:
    shots_html = ''.join("<div class='shot'><div class='small'>"+esc(s)+"</div><img src='"+esc(s)+"' loading='lazy'></div>" for s in shots)
else:
    shots_html = "<p class='small'>No screenshots found. (Install/enable gowitness or eyewitness for web screenshot evidence.)</p>"

# attackable assets
assets_rows=[]; assets_count=0; attackable_count=0
assets_path=os.path.join(root,'logs','assets.json')
if os.path.exists(assets_path):
    try:
        ad=json.load(open(assets_path))
        aitems=ad.get('assets',[])
        assets_count=len(aitems)
        for a in aitems:
            score=int(a.get('risk_score',0))
            attackable=bool(a.get('attackable'))
            if attackable: attackable_count+=1
            sev = 'critical' if score>=80 else 'high' if score>=60 else 'medium' if score>=35 else 'low' if score>=15 else 'info'
            reasons=esc(str(a.get('reasons_summary','')))
            ports=esc(str(a.get('open_ports_summary','')))
            host=esc(str(a.get('hostname','')))
            ip=esc(str(a.get('ip','')))
            osn=esc(str(a.get('os','')))
            status=esc(str(a.get('status','')))
            assets_rows.append("<tr><td><span class='badge "+sev+"'>"+str(score)+"</span></td><td><b>"+ip+"</b><div class='small'>"+host+"</div></td><td>"+osn+"</td><td>"+status+"</td><td>"+(ports or '-')+"</td><td>"+(reasons or '-')+"</td></tr>")
    except Exception:
        pass
assets_html = "\n".join(assets_rows) if assets_rows else "<tr><td colspan='6'>No asset inventory found (run assets/full/network mode).</td></tr>"

# markdown-ish dashboard body
lines=[]
for line in md.splitlines():
    e=html.escape(line)
    if line.startswith('# '): lines.append('<h1>'+e[2:]+'</h1>')
    elif line.startswith('## '): lines.append('<h2>'+e[3:]+'</h2>')
    elif line.startswith('### '): lines.append('<h3>'+e[4:]+'</h3>')
    elif line.startswith('- '): lines.append('<div class="li">• '+e[2:]+'</div>')
    elif re.match(r'^\|.*\|$', line): lines.append('<div class="tbl">'+e+'</div>')
    elif line.strip() == '': lines.append('<div class="sp"></div>')
    else: lines.append('<div>'+e+'</div>')
body="\n".join(lines)

# Dashboard panels
total_findings = len(findings)
def sev_count(k): return counts.get(k,0)
def bar(name, val, total, color):
    pct = int((val/total)*100) if total else 0
    return f"<div class='barrow'><div class='barlabel'>{name}</div><div class='bartrack'><div class='barfill' style='width:{pct}%;background:{color}'></div></div><div class='barval'>{val}</div></div>"
bars = ''.join([
    bar('Critical', sev_count('critical'), max(total_findings,1), '#dc2626'),
    bar('High', sev_count('high'), max(total_findings,1), '#ea580c'),
    bar('Medium', sev_count('medium'), max(total_findings,1), '#d97706'),
    bar('Low', sev_count('low'), max(total_findings,1), '#0891b2'),
    bar('Info', sev_count('info'), max(total_findings,1), '#2563eb'),
])

top_preview = ''.join(row_for(f) for f in findings[:8]) if findings else "<tr><td colspan='7'>No findings extracted.</td></tr>"
asset_preview = ''.join(assets_rows[:8]) if assets_rows else "<tr><td colspan='6'>No asset data. Run assets/network/full mode.</td></tr>"

dashboard_html = f'''
<div class="dashgrid">
  <div class="panel">
    <h3>Scan Overview</h3>
    <div class="kv"><span>Target</span><b>{esc(target_host)}</b></div>
    <div class="kv"><span>IP</span><b>{esc(target_ip)}</b></div>
    <div class="kv"><span>Mode / Profile</span><b>{esc(mode)} / {esc(intensity.upper())}</b></div>
    <div class="kv"><span>Duration</span><b>{esc(duration)}s</b></div>
    <div class="kv"><span>Open TCP Ports</span><b>{esc(open_ports)}</b></div>
    <div class="kv"><span>Web Targets</span><b>{esc(web_targets)}</b></div>
    <div class="kv"><span>Total Findings</span><b>{total_findings}</b></div>
    <div class="kv"><span>Attackable Assets</span><b>{attackable_count} / {assets_count}</b></div>
  </div>
  <div class="panel">
    <h3>Severity Breakdown</h3>
    {bars}
    <p class="small" style="margin-top:10px;">Prioritize Critical/High + Likely findings first, then validate manually.</p>
  </div>
</div>
<div class="dashgrid">
  <div class="panel">
    <h3>Top Findings (Preview)</h3>
    <div style="overflow:auto; max-height:320px;">
      <table><thead><tr><th>Severity</th><th>Confidence</th><th>Finding</th><th>Source</th><th>References</th><th>Status</th><th>Details</th></tr></thead><tbody>{top_preview}</tbody></table>
    </div>
    <p class="small">Open “Top Findings” / “All Findings” tabs for full triage.</p>
  </div>
  <div class="panel">
    <h3>Attackable Assets (Preview)</h3>
    <div style="overflow:auto; max-height:320px;">
      <table><thead><tr><th>Risk Score</th><th>Host</th><th>OS / Device</th><th>Status</th><th>Open Services</th><th>Why Attackable / Evidence</th></tr></thead><tbody>{asset_preview}</tbody></table>
    </div>
    <p class="small">Open “Attackable Assets” tab for full ranked list.</p>
  </div>
</div>
<div class="panel">
  <h3>Next Actions</h3>
  <div class="li">• Review <b>Critical/High</b> findings and confirm with PoC/evidence in <code>poc/</code>.</div>
  <div class="li">• Check <b>Attackable Assets</b> tab for exposed services/devices and risky hosts.</div>
  <div class="li">• Use status dropdowns to mark <b>Confirmed / False Positive / Needs Retest</b>, then export status JSON.</div>
  <div class="li">• Re-run with <code>--resume</code> for the same output folder after fixing config/tools.</div>
</div>
<details class="panel" style="margin-top:12px;"><summary style="cursor:pointer;font-weight:700;">Full Markdown Report (Embedded)</summary>
<div style="margin-top:10px;">{body}</div></details>
'''

template = '''<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SHADOWSCAN Report - __TARGET__</title>
<style>
:root{--bg:#0b1220;--panel:#111827;--card:#1f2937;--muted:#94a3b8;--text:#e5e7eb;--line:#334155;--accent:#3b82f6}
*{box-sizing:border-box} body{margin:0;font-family:ui-sans-serif,system-ui,Segoe UI,Roboto,Arial,sans-serif;background:var(--bg);color:var(--text)}
.wrap{max-width:1500px;margin:0 auto;padding:20px}
.header{padding:20px;border:1px solid var(--line);background:linear-gradient(135deg,#111827,#0b1220);border-radius:12px;margin-bottom:16px}
h1,h2,h3{margin:.2rem 0 .8rem 0} h1{font-size:28px} .sub{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase} .card .v{font-size:24px;font-weight:700;margin-top:6px}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0}
.tabbtn{background:#111827;color:var(--text);border:1px solid var(--line);padding:10px 14px;border-radius:8px;cursor:pointer}
.tabbtn.active{background:#1d4ed8;border-color:#3b82f6}
.view{display:none;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px}
.view.active{display:block}
table{width:100%;border-collapse:collapse;font-size:14px} th,td{border-bottom:1px solid var(--line);padding:10px;vertical-align:top;text-align:left}
th{color:#bfdbfe;position:sticky;top:0;background:#111827;z-index:1}
.badge{padding:3px 8px;border-radius:999px;font-size:11px;font-weight:700;display:inline-block}
.critical{background:#7f1d1d;color:#fecaca} .high{background:#7c2d12;color:#fed7aa} .medium{background:#78350f;color:#fde68a} .low{background:#164e63;color:#a5f3fc} .info{background:#1e3a8a;color:#bfdbfe}
.pill{padding:2px 8px;border-radius:999px;background:#0f172a;border:1px solid var(--line);font-size:11px;color:#cbd5e1}
.tbl{font-family:ui-monospace,Menlo,monospace;white-space:pre-wrap;overflow:auto;padding:2px 0} .li{margin-left:14px;padding:2px 0} .sp{height:8px}
pre{white-space:pre-wrap;word-break:break-word;background:#0b1220;border:1px solid var(--line);padding:12px;border-radius:8px;max-height:60vh;overflow:auto}
.notice{background:#172554;border:1px solid #1d4ed8;padding:10px 12px;border-radius:8px;margin:10px 0;color:#dbeafe}
.small{color:var(--muted);font-size:12px}
.evbox{margin-top:8px}
.toolbar{margin:10px 0; display:flex; gap:10px; flex-wrap:wrap; align-items:center;}
.toolbar input,.toolbar select,.statussel{padding:10px; border-radius:8px; border:1px solid #334155; background:#0b1220; color:#e5e7eb;}
.toolbar input{flex:1; min-width:260px}
.statussel{padding:6px; font-size:12px}
.shots{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px}
.shot{background:#0b1220;border:1px solid #334155;border-radius:8px;padding:8px}
.shot img{width:100%;border-radius:6px;border:1px solid #334155;margin-top:6px}
.dashgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:12px;margin:12px 0}
.panel{background:#0f172a;border:1px solid #334155;border-radius:10px;padding:14px;margin:10px 0}
.kv{display:flex;justify-content:space-between;gap:12px;padding:6px 0;border-bottom:1px dashed #243244}
.kv:last-child{border-bottom:none}
.barrow{display:grid;grid-template-columns:90px 1fr 40px;gap:10px;align-items:center;margin:8px 0}
.bartrack{background:#111827;border:1px solid #334155;border-radius:999px;height:12px;overflow:hidden}
.barfill{height:100%;border-radius:999px}
.barlabel{color:#cbd5e1;font-size:13px}.barval{color:#e5e7eb;font-weight:700;text-align:right}
</style></head>
<body><div class="wrap">
  <div class="header">
    <h1>SHADOWSCAN — Penetration Test Report</h1>
    <div class="sub">Created by Ahmad Shaito | Target: <strong>__TARGET__</strong> (__IP__) | Mode: __MODE__ | Profile: __PROFILE__ | Duration: __DURATION__s</div>
    <div class="notice">Confidential — Authorized testing only. Automated findings require manual validation. Prioritize Critical/High + Likely first.</div>
  </div>
  <div class="cards">
    <div class="card"><div class="k">Open TCP Ports</div><div class="v">__OPEN_PORTS__</div></div>
    <div class="card"><div class="k">Web Targets</div><div class="v">__WEB_TARGETS__</div></div>
    <div class="card"><div class="k">Critical</div><div class="v">__CRITICAL__</div></div>
    <div class="card"><div class="k">High</div><div class="v">__HIGH__</div></div>
    <div class="card"><div class="k">Medium</div><div class="v">__MEDIUM__</div></div>
    <div class="card"><div class="k">Low / Info</div><div class="v">__LOW__ / __INFO__</div></div>
    <div class="card"><div class="k">Attackable Assets</div><div class="v">__ATTACKABLE_COUNT__</div></div>
  </div>
  <div class="tabs">
    <button class="tabbtn active" onclick="showView('dashboard',this)">Dashboard</button>
    <button class="tabbtn" onclick="showView('top',this)">Top Findings</button>
    <button class="tabbtn" onclick="showView('findings',this)">All Findings</button>
    <button class="tabbtn" onclick="showView('assets',this)">Attackable Assets</button>
    <button class="tabbtn" onclick="showView('screenshots',this)">Screenshots</button>
    <button class="tabbtn" onclick="showView('artifacts',this)">Artifacts</button>
    <button class="tabbtn" onclick="showView('raw',this)">Raw Report</button>
  </div>

  <div id="dashboard" class="view active">
    <h2>Dashboard</h2>
    <p class="small">Quick overview of scan results, risks, and attackable assets. Use tabs for full details.</p>
    __DASHBOARD__
  </div>

  <div id="top" class="view">
    <h2>Top Findings (Prioritized)</h2>
    <p class="small">Highest priority extracted candidates (Critical/High/Medium first). Validate manually.</p>
    <div style="overflow:auto; max-height:75vh;">
      <table><thead><tr><th>Severity</th><th>Confidence</th><th>Finding</th><th>Source</th><th>References</th><th>Status</th><th>Details</th></tr></thead><tbody>__TOP__</tbody></table>
    </div>
  </div>

  <div id="findings" class="view">
    <h2>All Findings (Auto-Extracted)</h2>
    <p class="small">All extracted rows shown. Use filters to focus on real/high-signal issues.</p>
    <div class="toolbar">
      <input id="findingFilter" onkeyup="filterFindings()" placeholder="Filter by keyword (title/source/evidence/reference)...">
      <select id="sevFilter" onchange="filterFindings()">
        <option value="">All severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
      <select id="confFilter" onchange="filterFindings()">
        <option value="">All confidence</option>
        <option value="Likely">Likely</option>
        <option value="Confirmed">Confirmed</option>
        <option value="Needs Review">Needs Review</option>
      </select>
      <button class="tabbtn" onclick="quickLikely()">Likely/Confirmed</button>
      <button class="tabbtn" onclick="exportFilteredCSV()">Export CSV</button>
      <button class="tabbtn" onclick="exportFilteredJSON()">Export JSON</button>
      <button class="tabbtn" onclick="copyFilteredMarkdown()">Copy Markdown</button>
      <button class="tabbtn" onclick="exportStatuses()">Export Status</button>
      <label class="tabbtn" style="cursor:pointer;">Import Status<input type="file" accept="application/json" style="display:none" onchange="importStatuses(this.files[0])"></label>
      <span class="small" id="findingCount"></span>
    </div>
    <div style="overflow:auto; max-height:75vh;">
      <table id="findingsTable"><thead><tr><th>Severity</th><th>Confidence</th><th>Finding</th><th>Source</th><th>References</th><th>Status</th><th>Details</th></tr></thead><tbody>__FINDINGS__</tbody></table>
    </div>
  </div>

  <div id="assets" class="view">
    <h2>Attackable Assets / Devices & Machines</h2>
    <p class="small">Discovered hosts ranked by attack-surface score (services/exposure/risk indicators). Validate before exploitation. Authorized targets only.</p>
    <div class="notice">Assets: __ASSET_COUNT__ | Attackable (score/exposure): __ATTACKABLE_COUNT__ | Export files: logs/assets.json, logs/attackable-assets.json</div>
    <div style="overflow:auto; max-height:75vh;">
      <table><thead><tr><th>Risk Score</th><th>Host</th><th>OS / Device</th><th>Status</th><th>Open Services</th><th>Why Attackable / Evidence</th></tr></thead><tbody>__ASSETS__</tbody></table>
    </div>
  </div>

  <div id="screenshots" class="view">
    <h2>Screenshots / Visual Evidence</h2>
    <p class="small">Screenshots captured by gowitness/eyewitness (if available).</p>
    <div class="shots">__SHOTS__</div>
  </div>

  <div id="artifacts" class="view">
    <h2>Artifacts / Evidence Files</h2>
    <div style="overflow:auto; max-height:75vh;">
      <table><thead><tr><th>File</th><th>Size (bytes)</th></tr></thead><tbody>__ARTIFACTS__</tbody></table>
    </div>
  </div>

  <div id="raw" class="view">
    <h2>Raw Markdown Report</h2>
    <pre>__RAW__</pre>
  </div>
</div>
<script>
function showView(id,btn){
  document.querySelectorAll('.view').forEach(v=>v.classList.remove('active'));
  document.querySelectorAll('.tabbtn').forEach(b=>b.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  btn.classList.add('active');
}
function filterFindings(){
  const q=(document.getElementById('findingFilter').value||'').toLowerCase();
  const sev=(document.getElementById('sevFilter').value||'').toLowerCase();
  const conf=(document.getElementById('confFilter').value||'').toLowerCase();
  const rows=document.querySelectorAll('#findingsTable tbody tr');
  let shown=0;
  rows.forEach(r=>{
    const t=r.innerText.toLowerCase();
    const rowSev=(r.querySelector('.badge')?.innerText||'').toLowerCase();
    const rowConf=(r.querySelector('.pill')?.innerText||'').toLowerCase();
    const ok=(!q || t.includes(q)) && (!sev || rowSev===sev) && (!conf || rowConf===conf);
    r.style.display=ok?'':'none'; if(ok) shown++;
  });
  const c=document.getElementById('findingCount'); if(c) c.textContent = shown + ' / ' + rows.length + ' rows shown';
}
function visibleFindingRows(){
  return Array.from(document.querySelectorAll('#findingsTable tbody tr')).filter(r=>r.style.display!=='none');
}
function rowToObj(r){
  const tds=r.querySelectorAll('td');
  return {severity:(tds[0]?.innerText||'').trim(), confidence:(tds[1]?.innerText||'').trim(), finding:(tds[2]?.innerText||'').trim(), source:(tds[3]?.innerText||'').trim(), references:(tds[4]?.innerText||'').trim(), status:(tds[5]?.innerText||'').trim(), details:(tds[6]?.innerText||'').trim()};
}
function download(name, content, type){
  const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([content],{type:type||'text/plain'})); a.download=name; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),500);
}
function exportFilteredCSV(){
  const rows=visibleFindingRows().map(rowToObj);
  const cols=['severity','confidence','finding','source','references','status','details'];
  const esc=v=>'"'+String(v||'').replace(/"/g,'""')+'"';
  const csv=[cols.join(',')].concat(rows.map(r=>cols.map(c=>esc(r[c])).join(','))).join('\\n');
  download('findings-filtered.csv', csv, 'text/csv');
}
function exportFilteredJSON(){
  const rows=visibleFindingRows().map(rowToObj);
  download('findings-filtered.json', JSON.stringify(rows,null,2), 'application/json');
}
function copyFilteredMarkdown(){
  const rows=visibleFindingRows().map(rowToObj);
  const md = rows.map(r=>`- [${r.severity}] (${r.confidence}) [${r.status}] ${r.finding} | source: ${r.source} | refs: ${r.references}`).join('\\n');
  navigator.clipboard?.writeText(md).then(()=>alert('Copied '+rows.length+' findings as Markdown')).catch(()=>{ download('findings.md', md, 'text/markdown'); });
}
function quickLikely(){
  const conf=document.getElementById('confFilter');
  conf.value = (conf.value==='Likely') ? '' : 'Likely';
  filterFindings();
}
const STATUS_KEY='shadowscan_status_'+location.pathname;
function loadStatuses(){
  try{ return JSON.parse(localStorage.getItem(STATUS_KEY)||'{}'); }catch(e){ return {}; }
}
function saveStatuses(map){ localStorage.setItem(STATUS_KEY, JSON.stringify(map)); }
function updateStatus(sel){
  const id=sel.dataset.id; const map=loadStatuses(); map[id]=sel.value; saveStatuses(map);
  const row=sel.closest('tr'); const sv=row?.querySelector('.statusval'); if(sv) sv.textContent=sel.value;
}
function applySavedStatuses(){
  const map=loadStatuses();
  document.querySelectorAll('.statussel[data-id]').forEach(sel=>{
    const id=sel.dataset.id; if(map[id]){ sel.value=map[id]; const sv=sel.closest('tr')?.querySelector('.statusval'); if(sv) sv.textContent=map[id]; }
  });
}
function exportStatuses(){
  download('finding-status.json', JSON.stringify(loadStatuses(),null,2), 'application/json');
}
function importStatuses(file){
  const r=new FileReader(); r.onload=()=>{ try{ const m=JSON.parse(r.result); saveStatuses(m); applySavedStatuses(); alert('Statuses imported'); }catch(e){ alert('Invalid status JSON'); } }; r.readAsText(file);
}
window.addEventListener('load', ()=>{ applySavedStatuses(); filterFindings(); });
</script>
</body></html>'''
repls = {
  '__TARGET__': esc(target_host),'__IP__': esc(target_ip),'__MODE__': esc(mode),'__PROFILE__': esc(intensity.upper()),
  '__DURATION__': esc(duration),'__OPEN_PORTS__': esc(open_ports),'__WEB_TARGETS__': esc(web_targets),
  '__CRITICAL__': str(counts.get('critical',0)),'__HIGH__': str(counts.get('high',0)),'__MEDIUM__': str(counts.get('medium',0)),
  '__LOW__': str(counts.get('low',0)),'__INFO__': str(counts.get('info',0)),
  '__BODY__': body,'__DASHBOARD__': dashboard_html,'__TOP__': top_rows,'__FINDINGS__': findings_rows,'__ARTIFACTS__': art_html,'__RAW__': escaped,'__SHOTS__': shots_html,'__ASSETS__': assets_html,'__ASSET_COUNT__': str(assets_count),'__ATTACKABLE_COUNT__': str(attackable_count),
}
out = template
for k,v in repls.items(): out = out.replace(k,v)
pathlib.Path(html_path).write_text(out, encoding='utf-8')
print(html_path)
PY
    ok "HTML report (dashboard): $REPORT_HTML"
  fi

  ok "Markdown report: $REPORT_MD"
}

# =========================
# Command runner
# =========================
run_cmd() {
  # $1=description $2=outfile $3...=command
  local desc="$1" outfile="$2"; shift 2
  local cmd=("$@")
  log "Running: $desc"
  debug "Command: ${cmd[*]}"
  debug "Output: $outfile"

  # Resume: skip if previous run completed
  if [[ "$RESUME" == "true" && -f "$outfile" ]] && grep -q "### EXIT_CODE:" "$outfile" 2>/dev/null; then
    ok "Resume: skipping (already exists) - $desc"
    return 0
  fi

  # Dry run
  if [[ "$DRY_RUN" == "true" ]]; then
    {
      echo "### DRY_RUN"
      echo "### COMMAND: ${cmd[*]}"
      echo "### START: $(date -Iseconds)"
      echo "(not executed)"
      echo "### END: $(date -Iseconds)"
      echo "### EXIT_CODE: 0"
    } > "$outfile"
    warn "Dry-run: $desc"
    return 0
  fi

  {
    echo "### COMMAND: ${cmd[*]}"
    echo "### START: $(date -Iseconds)"
    echo
  } > "$outfile"

  # Run and capture exit code without killing the whole script
  set +e
  if [[ "$TIMEOUT_PER_TOOL" != "0" ]] && have timeout; then
    timeout --preserve-status "${TIMEOUT_PER_TOOL}s" "${cmd[@]}" >> "$outfile" 2>&1
  else
    "${cmd[@]}" >> "$outfile" 2>&1
  fi
  local rc=$?
  set -e

  {
    echo
    echo "### END: $(date -Iseconds)"
    echo "### EXIT_CODE: $rc"
  } >> "$outfile"

  if [[ $rc -eq 0 ]]; then
    ok "$desc completed (exit $rc)"
  else
    warn "$desc finished with exit code $rc (see $outfile)"
  fi
  return 0
}

run_shell() {
  # $1=description $2=outfile $3=shell command string
  local desc="$1" outfile="$2" cmdstr="$3"
  log "Running: $desc"
  debug "Shell: $cmdstr"

  if [[ "$RESUME" == "true" && -f "$outfile" ]] && grep -q "### EXIT_CODE:" "$outfile" 2>/dev/null; then
    ok "Resume: skipping (already exists) - $desc"
    return 0
  fi
  if [[ "$DRY_RUN" == "true" ]]; then
    {
      echo "### DRY_RUN"
      echo "### COMMAND: $cmdstr"
      echo "### START: $(date -Iseconds)"
      echo "(not executed)"
      echo "### END: $(date -Iseconds)"
      echo "### EXIT_CODE: 0"
    } > "$outfile"
    warn "Dry-run: $desc"
    return 0
  fi

  {
    echo "### COMMAND: $cmdstr"
    echo "### START: $(date -Iseconds)"
    echo
  } > "$outfile"
  set +e
  if [[ "$TIMEOUT_PER_TOOL" != "0" ]] && have timeout; then
    timeout --preserve-status "${TIMEOUT_PER_TOOL}s" bash -lc "$cmdstr" >> "$outfile" 2>&1
  else
    bash -lc "$cmdstr" >> "$outfile" 2>&1
  fi
  local rc=$?
  set -e
  {
    echo
    echo "### END: $(date -Iseconds)"
    echo "### EXIT_CODE: $rc"
  } >> "$outfile"
  if [[ $rc -eq 0 ]]; then ok "$desc completed"; else warn "$desc exit code $rc (see $outfile)"; fi
  return 0
}

require_target() {
  [[ -n "$TARGET" ]] || die "This function requires a single -t target."
}

# =========================
# Target normalization
# =========================
normalize_target() {
  require_target
  local t="$TARGET"
  # strip trailing slash
  t="${t%/}"

  TARGET_RAW="$t"
  if [[ "$t" =~ ^https?:// ]]; then
    TARGET_URL="$t"
    TARGET_HOST="$(echo "$t" | sed -E 's#https?://##; s#/.*##; s#:.*##')"
  else
    TARGET_URL=""
    TARGET_HOST="$(echo "$t" | sed -E 's#/.*##; s#:.*##')"
  fi

  # Resolve IP if possible
  TARGET_IP=""
  if have dig; then
    TARGET_IP="$(dig +short "$TARGET_HOST" 2>/dev/null | grep -E '^[0-9.]+' | head -n1 || true)"
  elif have host; then
    TARGET_IP="$(host "$TARGET_HOST" 2>/dev/null | awk '/has address/ {print $4; exit}' || true)"
  elif have getent; then
    TARGET_IP="$(getent ahostsv4 "$TARGET_HOST" 2>/dev/null | awk '{print $1; exit}' || true)"
  fi

  ok "Target raw:  $TARGET_RAW"
  ok "Target host: $TARGET_HOST"
  [[ -n "$TARGET_IP" ]] && ok "Resolved IP:  $TARGET_IP" || warn "Could not resolve IP (may be a CIDR/local name/offline DNS)."
  [[ -n "$TARGET_URL" ]] && ok "Target URL:  $TARGET_URL"
}

# =========================
# RECONNAISSANCE
# =========================
recon_passive() {
  section "Phase 1: Passive / Basic Reconnaissance"
  report_append "## 1. Reconnaissance\n"

  local out="$OUTDIR/recon"
  mkdir -p "$out"

  # WHOIS
  if have whois; then
    run_cmd "WHOIS lookup" "$out/whois.txt" whois "$TARGET_HOST"
    report_section_file "WHOIS" "$out/whois.txt"
  fi

  # DNS records
  if have dig; then
    run_cmd "DNS A/AAAA/MX/NS/TXT/SOA records" "$out/dns_records.txt" dig "$TARGET_HOST" ANY +noall +answer
    run_shell "DNS full query (A)" "$out/dns_a.txt" "dig +short A '$TARGET_HOST'"
    run_shell "DNS MX" "$out/dns_mx.txt" "dig +short MX '$TARGET_HOST'"
    run_shell "DNS NS" "$out/dns_ns.txt" "dig +short NS '$TARGET_HOST'"
    run_shell "DNS TXT" "$out/dns_txt.txt" "dig +short TXT '$TARGET_HOST'"
    run_shell "DNS SOA" "$out/dns_soa.txt" "dig +short SOA '$TARGET_HOST'"
    report_section_file "DNS Records" "$out/dns_records.txt"
  elif have host; then
    run_cmd "host lookup" "$out/host.txt" host -a "$TARGET_HOST"
    report_section_file "Host Lookup" "$out/host.txt"
  fi

  # Reverse DNS
  if [[ -n "$TARGET_IP" ]]; then
    if have dig; then
      run_shell "Reverse DNS" "$out/reverse_dns.txt" "dig +short -x '$TARGET_IP'"
      report_section_file "Reverse DNS" "$out/reverse_dns.txt"
    fi
  fi

  # Subdomain enumeration (passive/active depending on tool)
  if [[ "$INTENSITY" != "light" ]]; then
    if have subfinder; then
      run_cmd "subfinder (passive subdomains)" "$out/subfinder.txt" subfinder -d "$TARGET_HOST" -silent
      report_section_file "Subdomains (subfinder)" "$out/subfinder.txt"
    fi
    if have assetfinder; then
      run_cmd "assetfinder" "$out/assetfinder.txt" assetfinder --subs-only "$TARGET_HOST"
      report_section_file "Subdomains (assetfinder)" "$out/assetfinder.txt"
    fi
    if have amass && [[ "$INTENSITY" == "deep" ]]; then
      run_cmd "amass passive enum" "$out/amass_passive.txt" amass enum -passive -d "$TARGET_HOST"
      report_section_file "Subdomains (amass passive)" "$out/amass_passive.txt"
    fi
    if have dnsenum; then
      run_cmd "dnsenum" "$out/dnsenum.txt" dnsenum --noreverse -o "$out/dnsenum.xml" "$TARGET_HOST"
      report_section_file "dnsenum" "$out/dnsenum.txt"
    elif have dnsrecon; then
      run_cmd "dnsrecon" "$out/dnsrecon.txt" dnsrecon -d "$TARGET_HOST"
      report_section_file "dnsrecon" "$out/dnsrecon.txt"
    fi
  fi

  # HTTP headers / quick probe
  if have curl; then
    local probe_url="$TARGET_URL"
    [[ -z "$probe_url" ]] && probe_url="http://$TARGET_HOST"
    run_shell "HTTP headers (HTTP)" "$out/http_headers.txt" "curl -sS -I -m 10 -A '$USER_AGENT' '$probe_url'"
    run_shell "HTTPS headers (HTTPS)" "$out/https_headers.txt" "curl -skS -I -m 10 -A '$USER_AGENT' 'https://$TARGET_HOST'"
    report_section_file "HTTP Headers" "$out/http_headers.txt"
    report_section_file "HTTPS Headers" "$out/https_headers.txt"
  fi

  # WhatWeb fingerprint
  if have whatweb; then
    local probe_url="$TARGET_URL"
    [[ -z "$probe_url" ]] && probe_url="http://$TARGET_HOST"
    run_cmd "WhatWeb fingerprint" "$out/whatweb.txt" whatweb -a 3 --color=never -v "$probe_url"
    report_section_file "WhatWeb" "$out/whatweb.txt"
  fi

  # WAF detection
  if have wafw00f; then
    local probe_url="$TARGET_URL"
    [[ -z "$probe_url" ]] && probe_url="http://$TARGET_HOST"
    run_cmd "wafw00f WAF detection" "$out/wafw00f.txt" wafw00f "$probe_url"
    report_section_file "WAF Detection (wafw00f)" "$out/wafw00f.txt"
  fi

  # theHarvester (OSINT)
  if have theHarvester && [[ "$INTENSITY" != "light" ]]; then
    run_cmd "theHarvester OSINT" "$out/theharvester.txt" theHarvester -d "$TARGET_HOST" -b all -l 200
    report_section_file "theHarvester OSINT" "$out/theharvester.txt"
  fi

  # sublist3r
  if have sublist3r && [[ "$INTENSITY" != "light" ]]; then
    run_cmd "sublist3r subdomain enum" "$out/sublist3r.txt" sublist3r -d "$TARGET_HOST" -o "$out/sublist3r.txt"
    report_section_file "Subdomains (sublist3r)" "$out/sublist3r.txt"
  fi

  # crt.sh certificate transparency (passive, via curl+jq/python)
  if have curl; then
    run_shell "crt.sh certificate transparency lookup" "$out/crtsh.txt" "curl -sS -m 20 'https://crt.sh/?q=%25.$TARGET_HOST&output=json' | python3 -c \"import sys,json\ntry:\n d=json.load(sys.stdin)\n names=sorted(set(x.get('name_value','') for x in d if x.get('name_value')))\n print('\\n'.join(names[:500]))\nexcept Exception as e:\n print('crt.sh parse error:', e)\" 2>/dev/null || echo 'crt.sh lookup failed or unavailable'"
    report_section_file "crt.sh Subdomains" "$out/crtsh.txt"
  fi

  # httpx probing (if available) - probe common URLs
  if have httpx; then
    local probe_url="$TARGET_URL"; [[ -z "$probe_url" ]] && probe_url="http://$TARGET_HOST"
    run_shell "httpx probe" "$out/httpx_probe.txt" "printf '%s\nhttps://%s\nhttp://%s\n' '$probe_url' '$TARGET_HOST' '$TARGET_HOST' | httpx -silent -status-code -title -tech-detect -server -ip -cdn -follow-redirects 2>/dev/null | sort -u"
    report_section_file "httpx Probe" "$out/httpx_probe.txt"
  fi

  # dnsx validation (resolve/discover)
  if have dnsx; then
    run_shell "dnsx DNS resolve/validation" "$out/dnsx.txt" "printf '%s\n' '$TARGET_HOST' | dnsx -silent -a -aaaa -mx -ns -txt -resp 2>/dev/null | head -n 200"
    report_section_file "dnsx" "$out/dnsx.txt"
  fi

  # DNS brute force (fierce) in deep mode
  if have fierce && [[ "$INTENSITY" == "deep" ]]; then
    run_cmd "fierce DNS enum" "$out/fierce.txt" fierce --domain "$TARGET_HOST"
    report_section_file "Fierce DNS" "$out/fierce.txt"
  fi
}

# =========================
# NETWORK SCANNING
# =========================
network_scan() {
  section "Phase 2: Network Scanning & Service Discovery"
  report_append "## 2. Network Scanning\n"
  local out="$OUTDIR/network"
  mkdir -p "$out"

  local ping_flag=()
  [[ "$NO_PING" == "true" ]] && ping_flag=(-Pn)

  # Host discovery (for CIDR/range) or single host check
  if [[ "$TARGET_HOST" == *"/"* || "$TARGET_HOST" == *"-"* ]]; then
    if have nmap; then
      run_cmd "Nmap host discovery" "$out/host_discovery.nmap" nmap -sn "$TARGET_HOST" -oA "$out/host_discovery"
      report_section_file "Host Discovery" "$out/host_discovery.nmap"
    fi
  fi

  # Optional fast port discovery with masscan/rustscan/naabu
  if [[ "$INTENSITY" == "deep" ]]; then
    if have masscan && [[ -n "$TARGET_IP" ]]; then
      run_cmd "masscan fast port sweep" "$out/masscan.txt" masscan "$TARGET_IP" -p1-65535 --rate "$RATE" --wait 3
      report_section_file "Masscan" "$out/masscan.txt"
    elif have rustscan && [[ -n "$TARGET_IP" ]]; then
      run_cmd "rustscan fast port sweep" "$out/rustscan.txt" rustscan -a "$TARGET_IP" --ulimit 5000 -- -sV
      report_section_file "Rustscan" "$out/rustscan.txt"
    elif have naabu; then
      run_cmd "naabu port scan" "$out/naabu.txt" naabu -host "$TARGET_HOST" -silent
      report_section_file "Naabu" "$out/naabu.txt"
    fi
  fi

  # Primary Nmap scan
  if have nmap; then
    local nmap_base=(nmap "${ping_flag[@]}" $TIMING -sV -sC -O --version-light)
    # shellcheck disable=SC2206
    local port_args=($PORT_SPEC)

    run_cmd "Nmap service/version scan" "$out/nmap_services.nmap" \
      "${nmap_base[@]}" "${port_args[@]}" -oA "$out/nmap_services" "$TARGET_HOST"
    report_section_file "Nmap Service/Version Scan" "$out/nmap_services.nmap"

    # Parse open ports
    if [[ -f "$out/nmap_services.nmap" ]]; then
      mapfile -t OPEN_TCP_PORTS < <(grep -E '^[0-9]+/tcp\s+open' "$out/nmap_services.nmap" | awk -F/ '{print $1}' | sort -n | uniq || true)
      if [[ ${#OPEN_TCP_PORTS[@]} -gt 0 ]]; then
        ok "Open TCP ports: ${OPEN_TCP_PORTS[*]}"
        report_append "### Open TCP Ports\n\n\`${OPEN_TCP_PORTS[*]}\`\n"
      else
        warn "No open TCP ports parsed from nmap output."
      fi
    fi

    # Targeted script scan on discovered ports
    if [[ ${#OPEN_TCP_PORTS[@]} -gt 0 ]]; then
      local ports_csv
      ports_csv=$(IFS=,; echo "${OPEN_TCP_PORTS[*]}")
      run_cmd "Nmap NSE script scan (targeted)" "$out/nmap_scripts.nmap" \
        nmap "${ping_flag[@]}" $TIMING -sV -p "$ports_csv" --script "$NMAP_SCRIPTS" -oA "$out/nmap_scripts" "$TARGET_HOST"
      report_section_file "Nmap NSE Scripts" "$out/nmap_scripts.nmap"

      # UDP scan (normal: top 20, deep: top 100)
      if [[ "$INTENSITY" != "light" ]]; then
        if [[ "$INTENSITY" == "deep" ]]; then
          run_cmd "Nmap UDP scan (top 100 UDP ports)" "$out/nmap_udp.nmap" \
            nmap "${ping_flag[@]}" -sU -sV --version-light --top-ports 100 -oA "$out/nmap_udp" "$TARGET_HOST"
        else
          run_cmd "Nmap UDP scan (top 20 UDP ports)" "$out/nmap_udp.nmap" \
            nmap "${ping_flag[@]}" -sU -sV --version-light --top-ports 20 -oA "$out/nmap_udp" "$TARGET_HOST"
        fi
        report_section_file "Nmap UDP Scan" "$out/nmap_udp.nmap"
      fi
    fi

    # Full port scan in deep mode (if not already full)
    if [[ "$INTENSITY" == "deep" && "$PORTS" != "full" ]]; then
      run_cmd "Nmap full TCP port scan" "$out/nmap_full_tcp.nmap" \
        nmap "${ping_flag[@]}" $TIMING -p- --open -oA "$out/nmap_full_tcp" "$TARGET_HOST"
      report_section_file "Nmap Full TCP Ports" "$out/nmap_full_tcp.nmap"
    fi
  else
    warn "nmap not found; skipping network scan phase."
  fi
}

# =========================
# SERVICE ENUMERATION
# =========================
port_open() {
  local p="$1"
  for op in "${OPEN_TCP_PORTS[@]:-}"; do [[ "$op" == "$p" ]] && return 0; done
  return 1
}

service_enum() {
  section "Phase 3: Service Enumeration"
  report_append "## 3. Service Enumeration\n"
  local out="$OUTDIR/enum"
  mkdir -p "$out"

  # If no parsed ports (e.g. nmap missing), still try common web enum based on mode
  if [[ ${#OPEN_TCP_PORTS[@]} -eq 0 ]]; then
    warn "No parsed open ports available; service-specific enumeration will be limited."
  fi

  # FTP (21)
  if port_open 21 || [[ "$INTENSITY" == "deep" ]]; then
    if have nmap; then
      run_cmd "Nmap FTP scripts" "$out/ftp_nmap.txt" nmap -Pn -p 21 --script ftp-anon,ftp-banner,ftp-syst,ftp-vsftpd-backdoor "$TARGET_HOST"
      report_section_file "FTP Enumeration" "$out/ftp_nmap.txt"
    fi
  fi

  # SSH (22)
  if port_open 22; then
    if have nmap; then
      run_cmd "Nmap SSH scripts" "$out/ssh_nmap.txt" nmap -Pn -p 22 --script ssh2-enum-algos,ssh-hostkey,ssh-auth-methods,sshv1,ssh-brute "$TARGET_HOST"
      report_section_file "SSH Enumeration" "$out/ssh_nmap.txt"
    fi
    if have ssh-audit; then
      run_cmd "ssh-audit" "$out/ssh_audit.txt" ssh-audit "$TARGET_HOST"
      report_section_file "SSH Audit" "$out/ssh_audit.txt"
    fi
  fi

  # SMTP (25/465/587)
  if port_open 25 || port_open 465 || port_open 587; then
    if have nmap; then
      run_cmd "Nmap SMTP scripts" "$out/smtp_nmap.txt" nmap -Pn -p 25,465,587 --script smtp-commands,smtp-enum-users,smtp-open-relay,smtp-ntlm-info "$TARGET_HOST"
      report_section_file "SMTP Enumeration" "$out/smtp_nmap.txt"
    fi
  fi

  # DNS (53)
  if port_open 53; then
    if have nmap; then
      run_cmd "Nmap DNS scripts" "$out/dns_nmap.txt" nmap -Pn -sU -sT -p 53 --script dns-recursion,dns-cache-snoop,dns-nsid,dns-zone-transfer "$TARGET_HOST"
      report_section_file "DNS Service Enumeration" "$out/dns_nmap.txt"
    fi
    if have dig; then
      run_shell "DNS zone transfer attempt (AXFR)" "$out/dns_axfr.txt" "dig axfr '$TARGET_HOST' @'$TARGET_HOST'"
      report_section_file "DNS Zone Transfer Attempt" "$out/dns_axfr.txt"
    fi
  fi

  # RPC / MSRPC (111/135)
  if port_open 111; then
    if have nmap; then
      run_cmd "Nmap RPC scripts" "$out/rpc_nmap.txt" nmap -Pn -p 111 --script rpcinfo,rpc-grind "$TARGET_HOST"
      report_section_file "RPC Enumeration" "$out/rpc_nmap.txt"
    fi
    if have rpcinfo; then
      run_cmd "rpcinfo" "$out/rpcinfo.txt" rpcinfo -p "$TARGET_HOST"
      report_section_file "rpcinfo" "$out/rpcinfo.txt"
    fi
  fi

  # SMB (139/445)
  if port_open 139 || port_open 445; then
    if have nmap; then
      run_cmd "Nmap SMB scripts" "$out/smb_nmap.txt" nmap -Pn -p 139,445 --script smb-os-discovery,smb-security-mode,smb-enum-shares,smb-enum-users,smb-protocols,smb2-security-mode,smb-vuln-ms17-010 "$TARGET_HOST"
      report_section_file "SMB Enumeration (Nmap)" "$out/smb_nmap.txt"
    fi
    if have smbclient; then
      run_shell "smbclient anonymous share list" "$out/smbclient_shares.txt" "smbclient -L '//$TARGET_HOST' -N 2>&1 || smbclient -L '//$TARGET_HOST' -U ''%'' 2>&1"
      report_section_file "SMB Shares (smbclient)" "$out/smbclient_shares.txt"
    fi
    if have smbmap; then
      run_cmd "smbmap" "$out/smbmap.txt" smbmap -H "$TARGET_HOST"
      report_section_file "SMBMap" "$out/smbmap.txt"
    fi
    if have enum4linux-ng; then
      run_cmd "enum4linux-ng" "$out/enum4linux_ng.txt" enum4linux-ng -A "$TARGET_HOST"
      report_section_file "enum4linux-ng" "$out/enum4linux_ng.txt"
    elif have enum4linux; then
      run_cmd "enum4linux" "$out/enum4linux.txt" enum4linux -a "$TARGET_HOST"
      report_section_file "enum4linux" "$out/enum4linux.txt"
    fi
    if have rpcclient; then
      run_shell "rpcclient null session enum" "$out/rpcclient_null.txt" "rpcclient -U '' -N -c 'srvinfo;enumdomusers;enumdomgroups;querydominfo;netshareenum;netshareenumall' '$TARGET_HOST' 2>&1 | head -n 200"
      report_section_file "rpcclient (null session)" "$out/rpcclient_null.txt"
    fi
  fi

  # SNMP (161)
  if port_open 161; then
    if have nmap; then
      run_cmd "Nmap SNMP scripts" "$out/snmp_nmap.txt" nmap -Pn -sU -p 161 --script snmp-info,snmp-interfaces,snmp-netstat,snmp-processes,snmp-sysdescr "$TARGET_HOST"
      report_section_file "SNMP Enumeration (Nmap)" "$out/snmp_nmap.txt"
    fi
    if have snmpwalk; then
      run_cmd "snmpwalk public" "$out/snmpwalk_public.txt" snmpwalk -v2c -c public "$TARGET_HOST"
      report_section_file "SNMP Walk (public)" "$out/snmpwalk_public.txt"
    fi
    if have onesixtyone && [[ -f /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt ]]; then
      run_cmd "onesixtyone community brute (common list)" "$out/onesixtyone.txt" onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt "$TARGET_HOST"
      report_section_file "onesixtyone" "$out/onesixtyone.txt"
    fi
  fi

  # LDAP (389/636/3268)
  if port_open 389 || port_open 636 || port_open 3268; then
    if have nmap; then
      run_cmd "Nmap LDAP scripts" "$out/ldap_nmap.txt" nmap -Pn -p 389,636,3268 --script ldap-rootdse,ldap-search,ldap-novell-getpass "$TARGET_HOST"
      report_section_file "LDAP Enumeration" "$out/ldap_nmap.txt"
    fi
    if have ldapsearch; then
      run_shell "ldapsearch anonymous base" "$out/ldapsearch_base.txt" "ldapsearch -x -H 'ldap://$TARGET_HOST' -s base namingcontexts 2>&1"
      report_section_file "LDAP Base Naming Contexts" "$out/ldapsearch_base.txt"
    fi
    if have ldapdomaindump; then
      mkdir -p "$out/ldapdomaindump"
      run_cmd "ldapdomaindump (anonymous attempt)" "$out/ldapdomaindump.txt" ldapdomaindump "ldap://$TARGET_HOST" -o "$out/ldapdomaindump"
      report_section_file "ldapdomaindump" "$out/ldapdomaindump.txt"
    fi
  fi

  # RDP (3389)
  if port_open 3389; then
    if have nmap; then
      run_cmd "Nmap RDP scripts" "$out/rdp_nmap.txt" nmap -Pn -p 3389 --script rdp-enum-encryption,rdp-ntlm-info,rdp-vuln-ms12-020 "$TARGET_HOST"
      report_section_file "RDP Enumeration" "$out/rdp_nmap.txt"
    fi
  fi

  # MySQL (3306)
  if port_open 3306; then
    if have nmap; then
      run_cmd "Nmap MySQL scripts" "$out/mysql_nmap.txt" nmap -Pn -p 3306 --script mysql-info,mysql-enum,mysql-empty-password,mysql-users "$TARGET_HOST"
      report_section_file "MySQL Enumeration" "$out/mysql_nmap.txt"
    fi
  fi

  # MSSQL (1433)
  if port_open 1433; then
    if have nmap; then
      run_cmd "Nmap MSSQL scripts" "$out/mssql_nmap.txt" nmap -Pn -p 1433 --script ms-sql-info,ms-sql-ntlm-info,ms-sql-empty-password,ms-sql-config "$TARGET_HOST"
      report_section_file "MSSQL Enumeration" "$out/mssql_nmap.txt"
    fi
  fi

  # NFS (2049)
  if port_open 2049; then
    if have nmap; then
      run_cmd "Nmap NFS scripts" "$out/nfs_nmap.txt" nmap -Pn -p 2049 --script nfs-ls,nfs-showmount,nfs-statfs "$TARGET_HOST"
      report_section_file "NFS Enumeration" "$out/nfs_nmap.txt"
    fi
    if have showmount; then
      run_cmd "showmount exports" "$out/showmount.txt" showmount -e "$TARGET_HOST"
      report_section_file "NFS Exports" "$out/showmount.txt"
    fi
  fi

  # Redis (6379)
  if port_open 6379; then
    if have nmap; then
      run_cmd "Nmap Redis scripts" "$out/redis_nmap.txt" nmap -Pn -p 6379 --script redis-info "$TARGET_HOST"
      report_section_file "Redis Enumeration" "$out/redis_nmap.txt"
    fi
  fi

  # NetBIOS (137/139)
  if port_open 139 || port_open 445; then
    if have nbtscan; then
      run_cmd "nbtscan" "$out/nbtscan.txt" nbtscan -rv "$TARGET_HOST"
      report_section_file "NBTScan" "$out/nbtscan.txt"
    fi
  fi

  # SMB/Windows deeper enum with netexec/crackmapexec
  if port_open 445; then
    if have netexec; then
      run_cmd "netexec SMB enum (anon/null)" "$out/netexec_smb.txt" netexec smb "$TARGET_HOST" -u '' -p '' --shares --users --groups --pass-pol
      report_section_file "NetExec SMB" "$out/netexec_smb.txt"
    elif have crackmapexec; then
      run_cmd "crackmapexec SMB enum (anon/null)" "$out/cme_smb.txt" crackmapexec smb "$TARGET_HOST" -u '' -p '' --shares
      report_section_file "CrackMapExec SMB" "$out/cme_smb.txt"
    fi
  fi

  # SMTP user enum
  if port_open 25; then
    if have smtp-user-enum && [[ -f "$USERLIST" ]]; then
      run_cmd "smtp-user-enum" "$out/smtp_user_enum.txt" smtp-user-enum -M VRFY -U "$USERLIST" -t "$TARGET_HOST"
      report_section_file "SMTP User Enum" "$out/smtp_user_enum.txt"
    fi
  fi

  # IKE/IPSec (500/udp) - note: UDP scan may not have detected; try if deep
  if [[ "$INTENSITY" == "deep" ]] && have ike-scan; then
    run_cmd "ike-scan" "$out/ike_scan.txt" ike-scan "$TARGET_HOST"
    report_section_file "IKE Scan" "$out/ike_scan.txt"
  fi

  # SNMP check
  if port_open 161 && have snmp-check; then
    run_cmd "snmp-check" "$out/snmp_check.txt" snmp-check "$TARGET_HOST"
    report_section_file "snmp-check" "$out/snmp_check.txt"
  fi

  # Nmap service-specific extra scripts for common services
  if have nmap && [[ ${#OPEN_TCP_PORTS[@]} -gt 0 ]]; then
    local ports_csv; ports_csv=$(IFS=,; echo "${OPEN_TCP_PORTS[*]}")
    run_cmd "Nmap banner grab (all open ports)" "$out/banner_grab.txt" nmap -Pn -sV --script banner -p "$ports_csv" "$TARGET_HOST"
    report_section_file "Banner Grab" "$out/banner_grab.txt"
  fi
}

# =========================
# WEB APPLICATION SCANNING
# =========================
collect_web_targets() {
  WEB_TARGETS=()
  local seen="|"

  add_web() {
    local u="$1"
    [[ -z "$u" ]] && return 0
    # scope guard: skip excluded hosts
    local h
    h=$(printf '%s' "$u" | sed -E 's#^[a-zA-Z]+://##; s#/.*$##; s#:.*$##')
    if is_excluded "$h"; then
      warn "Excluded by scope, skipping web target: $u"
      return 0
    fi
    if [[ "$seen" != *"|$u|"* ]]; then
      WEB_TARGETS+=("$u")
      seen+="$u|"
    fi
  }

  # If user gave URL, prioritize it
  if [[ -n "${TARGET_URL:-}" ]]; then
    add_web "$TARGET_URL"
  fi

  # Dynamic: parse nmap XML for http/https services
  local ports_to_try=()
  local xml="$OUTDIR/network/nmap_services.xml"
  [[ ! -f "$xml" ]] && xml="$OUTDIR/network/nmap_web_ports.xml"
  if [[ -f "$xml" ]] && have python3; then
    while IFS= read -r line; do
      [[ -n "$line" ]] && ports_to_try+=("$line")
    done < <(python3 - "$xml" <<'PY'
import sys, xml.etree.ElementTree as ET
try:
    tree=ET.parse(sys.argv[1])
    for p in tree.findall('.//port'):
        if p.get('protocol')!='tcp': continue
        state=p.find('state')
        if state is None or state.get('state')!='open': continue
        port=p.get('portid')
        svc=p.find('service')
        name=(svc.get('name') if svc is not None else '') or ''
        tunnel=(svc.get('tunnel') if svc is not None else '') or ''
        product=(svc.get('product') if svc is not None else '') or ''
        hint=(name+' '+tunnel+' '+product).lower()
        if any(k in hint for k in ['http','https','ssl','tls','web']):
            print(port)
        elif port in ('80','81','443','8000','8080','8081','8443','8888','9443','10000','3000','5000','9000'):
            print(port)
except Exception:
    pass
PY
)
  fi

  # Fallback: use parsed open ports / common ports
  if [[ ${#ports_to_try[@]} -eq 0 ]]; then
    if [[ ${#OPEN_TCP_PORTS[@]} -gt 0 ]]; then
      for p in "${OPEN_TCP_PORTS[@]}"; do
        case "$p" in
          80|81|443|8000|8008|8080|8081|8443|8888|9443|10000|3000|5000|9000|9443) ports_to_try+=("$p") ;;
        esac
      done
    else
      IFS=',' read -r -a ports_to_try <<< "$WEB_PORTS"
    fi
  fi

  for p in "${ports_to_try[@]}"; do
    case "$p" in
      443|8443|9443|10443|4443) add_web "https://${TARGET_HOST}:${p}" ;;
      80) add_web "http://${TARGET_HOST}" ;;
      *) add_web "http://${TARGET_HOST}:${p}" ;;
        esac
  done

  # In deep mode, also try https for common alt ports
  if [[ "$INTENSITY" == "deep" ]]; then
    for p in "${ports_to_try[@]}"; do
      case "$p" in
        443|8443|9443|10443|4443|80) ;; 
        *) add_web "https://${TARGET_HOST}:${p}" ;;
      esac
    done
  fi

  # Also try plain https on host
  add_web "https://${TARGET_HOST}"

  # Validate live web targets with httpx if available
  if have httpx && [[ ${#WEB_TARGETS[@]} -gt 0 ]]; then
    local tmp_urls="$OUTDIR/web/_candidate_urls.txt"
    printf '%s\n' "${WEB_TARGETS[@]}" | sort -u > "$tmp_urls"
    run_shell "httpx validate live web targets" "$OUTDIR/web/httpx_live.txt" "cat '$tmp_urls' | httpx -silent -mc 200,201,204,301,302,307,308,401,403,405 -title -tech-detect -status-code -server -o '$OUTDIR/web/httpx_live.txt' 2>/dev/null || true"
    if [[ -s "$OUTDIR/web/httpx_live.txt" ]]; then
      report_section_file "Live Web Targets (httpx)" "$OUTDIR/web/httpx_live.txt"
      # keep discovered URLs but also add any new ones
      while IFS= read -r line; do
        local u; u=$(echo "$line" | awk '{print $1}')
        [[ "$u" =~ ^https?:// ]] && add_web "$u"
      done < "$OUTDIR/web/httpx_live.txt"
    fi
  fi

  if [[ ${#WEB_TARGETS[@]} -eq 0 ]]; then
    warn "No web targets identified."
  else
    ok "Web targets (${#WEB_TARGETS[@]}):"
    for u in "${WEB_TARGETS[@]}"; do echo "  - $u" | _log_sink; done
  fi
}

web_scan() {
  section "Phase 4: Web Application Scanning"
  report_append "## 4. Web Application Scanning\n"
  local out="$OUTDIR/web"
  mkdir -p "$out"

  collect_web_targets
  if [[ ${#WEB_TARGETS[@]} -eq 0 ]]; then
    warn "No web targets to scan."
    return 0
  fi

  local idx=0
  for url in "${WEB_TARGETS[@]}"; do
    idx=$((idx+1))
    local safe
    safe="$(sanitize_name "$url")"
    local wout="$out/${idx}_${safe}"
    mkdir -p "$wout"
    section "Web Target: $url"
    report_append "### Target: $url\n"

    # Quick reachability check
    if have curl; then
      run_shell "HTTP probe" "$wout/probe.txt" "curl -skS -m 10 -A '$USER_AGENT' -o /dev/null -D - '$url' | head -n 60"
      report_section_file "Probe / Headers ($url)" "$wout/probe.txt"
    fi

    # robots.txt / sitemap / security.txt
    if have curl; then
      run_shell "Fetch common web files" "$wout/common_files.txt" "for p in robots.txt sitemap.xml security.txt .well-known/security.txt crossdomain.xml clientaccesspolicy.xml; do echo '--- /'\$p; curl -skS -m 10 -A '$USER_AGENT' '$url/'\$p | head -n 60; echo; done"
      report_section_file "Common Files ($url)" "$wout/common_files.txt"
    fi

    # WhatWeb
    if have whatweb; then
      run_cmd "WhatWeb ($url)" "$wout/whatweb.txt" whatweb -a 3 --color=never "$url"
      report_section_file "WhatWeb ($url)" "$wout/whatweb.txt"
    fi

    # Nikto
    if have nikto; then
      local nikto_cmd=(nikto -host "$url" -ask no -nointeractive -useragent "$USER_AGENT" -output "$wout/nikto.txt")
      # nikto writes its own output; also capture stdout
      run_cmd "Nikto scan ($url)" "$wout/nikto_console.txt" "${nikto_cmd[@]}"
      if [[ -f "$wout/nikto.txt" ]]; then
        report_section_file "Nikto ($url)" "$wout/nikto.txt"
      else
        report_section_file "Nikto Console ($url)" "$wout/nikto_console.txt"
      fi
    fi

    # Nmap HTTP vulnerability scripts
    if have nmap; then
      local hp; hp="$(echo "$url" | sed -E 's#https?://##; s#/.*##')"
      local hh="${hp%%:*}"; local hport="80"
      if [[ "$hp" == *:* ]]; then hport="${hp##*:}"; elif [[ "$url" == https://* ]]; then hport="443"; fi
      run_cmd "Nmap HTTP vuln/misconfig scripts ($url)" "$wout/nmap_http_scripts.txt" nmap -Pn -p "$hport" --script "http-enum,http-headers,http-methods,http-title,http-server-header,http-security-headers,http-robots.txt,http-csrf,http-dombased-xss,http-stored-xss,http-sql-injection,http-shellshock,http-default-accounts,http-open-redirect,http-vuln-*" "$hh"
      report_section_file "Nmap HTTP Scripts ($url)" "$wout/nmap_http_scripts.txt"
    fi

    # Directory enumeration (gobuster/ffuf/dirsearch/dirb)
    local wl="$WORDLIST"
    [[ "$INTENSITY" == "deep" && -f "$WORDLIST_BIG" ]] && wl="$WORDLIST_BIG"
    if [[ ! -f "$wl" ]]; then
      # fallback
      for cand in /usr/share/wordlists/dirb/common.txt /usr/share/seclists/Discovery/Web-Content/common.txt /usr/share/dirb/wordlists/common.txt; do
        [[ -f "$cand" ]] && wl="$cand" && break
      done
    fi

    if have gobuster && [[ -f "$wl" ]]; then
      run_cmd "Gobuster dir scan ($url)" "$wout/gobuster.txt" gobuster dir -u "$url" -w "$wl" -t "$THREADS" -q -k -a "$USER_AGENT" -o "$wout/gobuster_raw.txt"
      # gobuster may write to -o; also keep console
      [[ -f "$wout/gobuster_raw.txt" ]] && cp "$wout/gobuster_raw.txt" "$wout/gobuster.txt"
      report_section_file "Gobuster ($url)" "$wout/gobuster.txt"
    elif have ffuf && [[ -f "$wl" ]]; then
      run_cmd "ffuf dir scan ($url)" "$wout/ffuf.json" ffuf -u "${url%/}/FUZZ" -w "$wl" -t "$THREADS" -mc 200,204,301,302,307,308,401,403,405 -fc 404 -H "User-Agent: $USER_AGENT" -of json -o "$wout/ffuf.json" -s
      report_section_file "ffuf ($url)" "$wout/ffuf.json" json
    elif have dirsearch; then
      run_cmd "dirsearch ($url)" "$wout/dirsearch.txt" dirsearch -u "$url" -e php,asp,aspx,jsp,html,js,txt,bak,zip -t "$THREADS" --plain-text-report="$wout/dirsearch.txt"
      report_section_file "dirsearch ($url)" "$wout/dirsearch.txt"
    elif have dirb && [[ -f "$wl" ]]; then
      run_cmd "dirb ($url)" "$wout/dirb.txt" dirb "$url" "$wl" -S -a "$USER_AGENT" -o "$wout/dirb.txt"
      report_section_file "dirb ($url)" "$wout/dirb.txt"
    else
      warn "No directory brute-force tool/wordlist available for $url"
    fi

    # Feroxbuster (recursive discovery) in deep mode
    if have feroxbuster && [[ "$INTENSITY" == "deep" && -f "$wl" ]]; then
      run_cmd "Feroxbuster recursive scan ($url)" "$wout/feroxbuster.txt" feroxbuster -u "$url" -w "$wl" -t "$THREADS" -k -a "$USER_AGENT" -o "$wout/feroxbuster.txt" --silent --no-state
      report_section_file "Feroxbuster ($url)" "$wout/feroxbuster.txt"
    fi

    # URL discovery / crawling (gau/waybackurls/katana/hakrawler)
    if [[ "$ENABLE_CRAWL" == "true" ]]; then
      if have gau; then
        run_shell "gau URL discovery ($TARGET_HOST)" "$wout/gau_urls.txt" "printf '%s\\n' '$TARGET_HOST' | gau --threads 10 --timeout 30 2>/dev/null | head -n 500 | tee '$wout/gau_urls.txt' >/dev/null"
        report_section_file "GAU URLs ($url)" "$wout/gau_urls.txt"
      fi
      if have waybackurls; then
        run_shell "waybackurls ($TARGET_HOST)" "$wout/waybackurls.txt" "printf '%s\\n' '$TARGET_HOST' | waybackurls 2>/dev/null | head -n 500 | tee '$wout/waybackurls.txt' >/dev/null"
        report_section_file "Wayback URLs ($url)" "$wout/waybackurls.txt"
      fi
      if have katana; then
        run_cmd "katana crawl ($url)" "$wout/katana.txt" katana -u "$url" -silent -jc -d 2 -o "$wout/katana.txt"
        report_section_file "Katana Crawl ($url)" "$wout/katana.txt"
      elif have hakrawler; then
        run_shell "hakrawler ($url)" "$wout/hakrawler.txt" "printf '%s\\n' '$url' | hakrawler -d 2 -u 2>/dev/null | head -n 500 | tee '$wout/hakrawler.txt' >/dev/null"
        report_section_file "Hakrawler ($url)" "$wout/hakrawler.txt"
      fi
      # Consolidate discovered URLs
      run_shell "Consolidate discovered URLs" "$wout/all_urls.txt" "cat '$wout/gau_urls.txt' '$wout/waybackurls.txt' '$wout/katana.txt' '$wout/hakrawler.txt' 2>/dev/null | sed '/^$/d' | sort -u | head -n 1000 > '$wout/all_urls.txt' || true; wc -l < '$wout/all_urls.txt' 2>/dev/null || true"
      report_section_file "All Discovered URLs ($url)" "$wout/all_urls.txt"
    fi

    # Parameter discovery (arjun)
    if [[ "$ENABLE_ARJUN" == "true" ]] && have arjun; then
      run_cmd "Arjun parameter discovery ($url)" "$wout/arjun.txt" arjun -u "$url" -oT "$wout/arjun.txt"
      report_section_file "Arjun Parameters ($url)" "$wout/arjun.txt"
    fi

    # Wapiti web vulnerability scan
    if [[ "$ENABLE_WAPITI" == "true" ]] && have wapiti; then
      run_cmd "Wapiti scan ($url)" "$wout/wapiti.txt" wapiti -u "$url" -f txt -o "$wout/wapiti.txt" -m common,backup,brute_login_form,cookieflags,csp,csrf,exec,file,htaccess,http_headers,methods,nikto,permanentxss,redirect,sql,ssrf,upload,xss,xxe
      report_section_file "Wapiti ($url)" "$wout/wapiti.txt"
    fi

    # Dalfox XSS scan (opt-in, active)
    if [[ "$ENABLE_DALFOX" == "true" ]] && have dalfox; then
      run_cmd "Dalfox XSS scan ($url)" "$wout/dalfox.txt" dalfox url "$url" --silence --no-color -o "$wout/dalfox.txt"
      report_section_file "Dalfox ($url)" "$wout/dalfox.txt"
    fi

    # Commix command injection (opt-in, intrusive)
    if [[ "$ENABLE_COMMIX" == "true" ]] && have commix; then
      run_cmd "Commix test ($url)" "$wout/commix.txt" commix --url="$url" --batch --level=1 --output-dir="$wout/commix_out"
      report_section_file "Commix ($url)" "$wout/commix.txt"
    fi

    # Screenshots (gowitness) for evidence
    if have gowitness; then
      mkdir -p "$out/screenshots_$safe"
      run_cmd "gowitness screenshot ($url)" "$wout/gowitness.txt" gowitness single --url "$url" --screenshot-path "$out/screenshots_$safe" --disable-db --disable-logging
      report_section_file "gowitness ($url)" "$wout/gowitness.txt"
    elif have eyewitness; then
      mkdir -p "$out/eyewitness_$safe"
      run_cmd "EyeWitness ($url)" "$wout/eyewitness.txt" eyewitness --web --single "$url" -d "$out/eyewitness_$safe" --no-prompt
      report_section_file "EyeWitness ($url)" "$wout/eyewitness.txt"
    fi

    # API endpoint discovery (kiterunner) in deep mode
    if [[ "$INTENSITY" == "deep" ]] && { have kiterunner || have kr; }; then
      local krbin="kiterunner"; have kr && krbin="kr"
      run_cmd "Kiterunner API discovery ($url)" "$wout/kiterunner.txt" "$krbin" scan "$url" -w /usr/share/wordlists/dirb/common.txt
      report_section_file "Kiterunner ($url)" "$wout/kiterunner.txt"
    fi

    # JWT passive detection (evidence for manual validation)
    run_shell "JWT token detection ($url)" "$wout/jwt_check.txt" "grep -Eo 'eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9._-]+\\.[A-Za-z0-9._-]*' '$wout/probe.txt' '$wout/common_files.txt' 2>/dev/null | head -n 5 || echo 'No JWT token detected in initial responses.'"
    report_section_file "JWT Check ($url)" "$wout/jwt_check.txt"

    # SSL/TLS scan for HTTPS targets
    if [[ "$url" == https://* ]]; then
      local hostport
      hostport="$(echo "$url" | sed -E 's#https://##; s#/.*##')"
      if have testssl; then
        run_cmd "testssl ($hostport)" "$wout/testssl.txt" testssl --fast --warnings off "$hostport"
        report_section_file "testssl ($url)" "$wout/testssl.txt"
      elif have sslscan; then
        run_cmd "sslscan ($hostport)" "$wout/sslscan.txt" sslscan "$hostport"
        report_section_file "sslscan ($url)" "$wout/sslscan.txt"
      elif have sslyze; then
        run_cmd "sslyze ($hostport)" "$wout/sslyze.txt" sslyze "$hostport"
        report_section_file "sslyze ($url)" "$wout/sslyze.txt"
      fi
      if have nmap; then
        local ssl_port="443"
        [[ "$hostport" == *:* ]] && ssl_port="${hostport##*:}"
        local ssl_host="${hostport%%:*}"
        run_cmd "Nmap SSL ciphers ($ssl_host:$ssl_port)" "$wout/nmap_ssl.txt" nmap -Pn -p "$ssl_port" --script ssl-enum-ciphers,ssl-cert,ssl-heartbleed "$ssl_host"
        report_section_file "Nmap SSL Scripts ($url)" "$wout/nmap_ssl.txt"
      fi
    fi

    # Nuclei web scan (multi-pass for better coverage)
    if have nuclei; then
      local nuclei_cmd=(nuclei -u "$url" -severity "$NUCLEI_SEVERITY" -rate-limit "$RATE" -silent -o "$wout/nuclei.txt" -je "$wout/nuclei.jsonl")
      [[ -n "$NUCLEI_TEMPLATES" ]] && nuclei_cmd+=(-t "$NUCLEI_TEMPLATES")
      run_cmd "Nuclei scan ($url)" "$wout/nuclei_console.txt" "${nuclei_cmd[@]}"
      if [[ -f "$wout/nuclei.txt" ]]; then
        report_section_file "Nuclei ($url)" "$wout/nuclei.txt"
      else
        report_section_file "Nuclei Console ($url)" "$wout/nuclei_console.txt"
      fi
      [[ -f "$wout/nuclei.jsonl" ]] && ok "Nuclei JSONL evidence saved: $wout/nuclei.jsonl"

      # Deep mode: extra nuclei tag passes
      if [[ "$INTENSITY" == "deep" ]]; then
        run_cmd "Nuclei CVEs/misconfig/exposures ($url)" "$wout/nuclei_tags.txt" nuclei -u "$url" -tags cve,misconfig,exposure,default-login,tech -severity "$NUCLEI_SEVERITY" -rate-limit "$RATE" -silent -o "$wout/nuclei_tags.txt" -je "$wout/nuclei_tags.jsonl"
        report_section_file "Nuclei Tags (deep) ($url)" "$wout/nuclei_tags.txt"
      fi
    fi

    # SQLMap (opt-in only, can be intrusive)
    if [[ "$ENABLE_SQLMAP" == "true" ]] && have sqlmap; then
      warn "SQLMap is enabled (intrusive). Running in safe/batch mode with limited risk."
      run_cmd "SQLMap basic crawl/test ($url)" "$wout/sqlmap.txt" \
        sqlmap -u "$url" --batch --crawl=1 --level=1 --risk=1 --random-agent --threads=2 --timeout=30 --retries=1 --output-dir="$wout/sqlmap_out"
      report_section_file "SQLMap ($url)" "$wout/sqlmap.txt"
    else
      debug "SQLMap skipped (not enabled or not installed)."
    fi

    # Security headers analysis
    if have curl; then
      run_shell "Security headers check ($url)" "$wout/security_headers.txt" "echo '=== Response Headers ==='; curl -skS -I -m 10 -A '$USER_AGENT' '$url' | sed -n '1,60p'"
      report_section_file "Security Headers ($url)" "$wout/security_headers.txt"
    fi

    # Basic reflected parameter probe (non-exploitative marker reflection check)
    if have curl; then
      run_shell "Basic reflection check (canary)" "$wout/reflection_check.txt" "curl -skS -m 10 -A '$USER_AGENT' '${url%/}/?pentest_canary=PROBE12345' | grep -n 'PROBE12345' | head -n 20 || echo 'No direct reflection observed in response body for simple canary parameter.'"
      report_section_file "Reflection Check ($url)" "$wout/reflection_check.txt"
    fi

    # CMS detection & scans
    if have curl; then
      run_shell "CMS detection" "$wout/cms_check.txt" "wp=\$(curl -skS -m 10 -o /dev/null -w '%{http_code}' '$url/wp-login.php'); dr=\$(curl -skS -m 10 -o /dev/null -w '%{http_code}' '$url/user/login'); jm=\$(curl -skS -m 10 -o /dev/null -w '%{http_code}' '$url/administrator/'); echo \"wp-login.php HTTP: \$wp\"; echo \"drupal /user/login HTTP: \$dr\"; echo \"joomla /administrator/ HTTP: \$jm\"; if [ \"\$wp\" = \"200\" ] || [ \"\$wp\" = \"302\" ]; then echo 'CMS: WordPress likely present.'; fi; if [ \"\$dr\" = \"200\" ] || [ \"\$dr\" = \"302\" ]; then echo 'CMS: Drupal likely present.'; fi; if [ \"\$jm\" = \"200\" ] || [ \"\$jm\" = \"302\" ]; then echo 'CMS: Joomla likely present.'; fi"
      report_section_file "CMS Detection ($url)" "$wout/cms_check.txt"
      if have wpscan && grep -qi "WordPress likely present" "$wout/cms_check.txt" 2>/dev/null; then
        run_cmd "WPScan (enumeration)" "$wout/wpscan.txt" wpscan --url "$url" --no-update --random-user-agent --enumerate vp,vt,u,cb,dbe --plugins-detection mixed --disable-tls-checks
        report_section_file "WPScan ($url)" "$wout/wpscan.txt"
      fi
      if have droopescan && grep -qi "Drupal likely present" "$wout/cms_check.txt" 2>/dev/null; then
        run_cmd "droopescan (Drupal)" "$wout/droopescan.txt" droopescan scan drupal -u "$url"
        report_section_file "Droopescan ($url)" "$wout/droopescan.txt"
      fi
      if have joomscan && grep -qi "Joomla likely present" "$wout/cms_check.txt" 2>/dev/null; then
        run_cmd "joomscan" "$wout/joomscan.txt" joomscan --url "$url" -ec
        report_section_file "Joomscan ($url)" "$wout/joomscan.txt"
      fi
    fi
  done
}

# =========================
# VULNERABILITY / CORRELATION
# =========================
vuln_scan() {
  section "Phase 5: Vulnerability Assessment & Correlation"
  report_append "## 5. Vulnerability Assessment\n"
  local out="$OUTDIR/vuln"
  mkdir -p "$out"

  # Nmap vuln scripts on discovered ports (if not already covered)
  if have nmap && [[ ${#OPEN_TCP_PORTS[@]} -gt 0 ]]; then
    local ports_csv
    ports_csv=$(IFS=,; echo "${OPEN_TCP_PORTS[*]}")
    run_cmd "Nmap vuln scripts (focused)" "$out/nmap_vuln.txt" \
      nmap -Pn $TIMING -sV -p "$ports_csv" --script vuln -oA "$out/nmap_vuln" "$TARGET_HOST"
    report_section_file "Nmap Vuln Scripts" "$out/nmap_vuln.txt"

    # Vulners CVE correlation (if nmap vulners script is installed)
    run_cmd "Nmap vulners CVE check" "$out/nmap_vulners.txt" \
      nmap -Pn -sV -p "$ports_csv" --script vulners,vulscan --script-args mincvss=5.0 "$TARGET_HOST"
    report_section_file "Nmap Vulners/Vulscan" "$out/nmap_vulners.txt"
  fi

  # Nuclei against host (network-level templates) in deep mode
  if have nuclei && [[ "$INTENSITY" == "deep" ]]; then
    run_cmd "Nuclei host scan" "$out/nuclei_host.txt" nuclei -target "$TARGET_HOST" -severity "$NUCLEI_SEVERITY" -rate-limit "$RATE" -silent -o "$out/nuclei_host.txt"
    report_section_file "Nuclei Host Scan" "$out/nuclei_host.txt"
  fi

  # Searchsploit correlation from nmap XML
  if have searchsploit; then
    local nmap_xml="$OUTDIR/network/nmap_services.xml"
    if [[ -f "$nmap_xml" ]]; then
      run_cmd "searchsploit --nmap" "$out/searchsploit_nmap.txt" searchsploit --nmap "$nmap_xml"
      report_section_file "Searchsploit (from Nmap XML)" "$out/searchsploit_nmap.txt"
    else
      warn "No nmap_services.xml found for searchsploit correlation."
    fi
  fi

  # Extract CVEs / version strings from outputs for manual review
  run_shell "Extract version/CVE indicators" "$out/indicators.txt" "grep -RInE 'CVE-[0-9]{4}-[0-9]+|[0-9]+\\.[0-9]+\\.[0-9]+[a-zA-Z0-9._-]*|vulnerable|weak cipher|anonymous|default password' '$OUTDIR/network' '$OUTDIR/enum' '$OUTDIR/web' 2>/dev/null | head -n 300 || echo 'No indicators matched.'"
  report_section_file "Indicators (CVE/Version/Keywords)" "$out/indicators.txt"

  # Optional brute-force checks (explicit opt-in)
  if [[ "$ENABLE_BRUTE" == "true" ]]; then
    warn "Brute-force module enabled. Ensure this is explicitly authorized."
    report_append "### Brute Force / Auth Checks (Opt-in)\n\nBrute force was enabled. Review outputs carefully.\n"
    if have hydra; then
      if port_open 22 && [[ -f "$USERLIST" ]]; then
        local pass_arg=()
        if [[ -f "$PASSLIST" ]]; then pass_arg=(-P "$PASSLIST"); else pass_arg=(-p "password"); fi
        run_cmd "Hydra SSH (cautious, limited)" "$out/hydra_ssh.txt" hydra -L "$USERLIST" "${pass_arg[@]}" -t 4 -f -o "$out/hydra_ssh_found.txt" "ssh://$TARGET_HOST"
        report_section_file "Hydra SSH" "$out/hydra_ssh.txt"
      fi
    else
      warn "hydra not installed; brute module skipped."
    fi
    # Kerbrute user enumeration (AD) - only if port 88 open
    if (port_open 88 || port_open 389) && have kerbrute && [[ -f "$USERLIST" ]]; then
      run_cmd "Kerbrute userenum (authorized)" "$out/kerbrute_userenum.txt" kerbrute userenum --dc "$TARGET_HOST" -d "$TARGET_HOST" "$USERLIST"
      report_section_file "Kerbrute User Enum" "$out/kerbrute_userenum.txt"
    fi
  else
    report_append "### Brute Force\n\nSkipped (not enabled). Use --enable-brute only with explicit authorization.\n"
  fi
}

# =========================
# Phase control
# =========================
should_run_phase() {
  local phase="$1"
  if [[ -n "$ONLY_PHASES" ]]; then
    [[ ",$ONLY_PHASES," == *",$phase,"* ]] && return 0 || return 1
  fi
  if [[ -n "$SKIP_PHASES" ]]; then
    [[ ",$SKIP_PHASES," == *",$phase,"* ]] && return 1 || return 0
  fi
  return 0
}

# =========================
# Scope helpers
# =========================
is_excluded() {
  local host="$1"
  [[ -z "$EXCLUDE_TARGETS" ]] && return 1
  IFS=',' read -r -a exs <<< "$EXCLUDE_TARGETS"
  for e in "${exs[@]}"; do
    e="$(echo "$e" | xargs)"
    [[ -z "$e" ]] && continue
    [[ "$host" == "$e" ]] && return 0
  done
  return 1
}

# =========================
# Attack Surface / Assets (new feature)
# =========================
asset_surface_scan() {
  section "Phase 6: Attack Surface / Attackable Assets Discovery"
  report_append "## 6. Attack Surface / Attackable Assets\n"
  local out="$OUTDIR/network"
  mkdir -p "$out"

  # If target is CIDR/range, do discovery first
  if [[ "$TARGET_HOST" == *"/"* || "$TARGET_HOST" == *"-"* ]]; then
    if have nmap; then
      run_cmd "Nmap asset discovery (live hosts)" "$out/asset_discovery.nmap" nmap -sn "$TARGET_HOST" -oA "$out/asset_discovery"
      report_section_file "Live Host Discovery" "$out/asset_discovery.nmap"
    fi
  fi

  # Build asset inventory from nmap XML outputs
  if have python3; then
    python3 - "$OUTDIR" "$TARGET_HOST" <<'PY'
import os, sys, json, csv, xml.etree.ElementTree as ET, re
outdir, target = sys.argv[1], sys.argv[2]
xmls=[]
for base in ['nmap_services.xml','nmap_full_tcp.xml','nmap_web_ports.xml','nmap_vuln.xml','asset_discovery.xml']:
    p=os.path.join(outdir,'network',base)
    if os.path.exists(p): xmls.append(p)
assets={}
def get_asset(ip, hostname=''):
    a=assets.setdefault(ip, {"ip":ip,"hostname":hostname,"status":"unknown","os":"","open_ports":[],"services":[],"risk_score":0,"risk_reasons":[]})
    if hostname and not a.get('hostname'): a['hostname']=hostname
    return a
for xf in xmls:
    try:
        tree=ET.parse(xf)
        for host in tree.findall('.//host'):
            status=host.find('status')
            addr=host.find("address[@addrtype='ipv4']")
            if addr is None: addr=host.find('address')
            if addr is None: continue
            ip=addr.get('addr','')
            if not ip: continue
            hn=''
            for h in host.findall('.//hostname'):
                if h.get('name'): hn=h.get('name'); break
            a=get_asset(ip,hn)
            if status is not None: a['status']=status.get('state',a['status'])
            osn=host.find('.//osmatch')
            if osn is not None and osn.get('name'): a['os']=osn.get('name')
            for p in host.findall('.//port'):
                if p.get('protocol')!='tcp': continue
                st=p.find('state')
                if st is None or st.get('state')!='open': continue
                port=p.get('portid')
                svc=p.find('service')
                name=(svc.get('name') if svc is not None else '') or ''
                prod=(svc.get('product') if svc is not None else '') or ''
                ver=(svc.get('version') if svc is not None else '') or ''
                extra=(svc.get('extrainfo') if svc is not None else '') or ''
                svcstr=' '.join(x for x in [name,prod,ver,extra] if x).strip()
                entry={"port":port,"service":name,"detail":svcstr}
                if port not in [x['port'] for x in a['open_ports']]:
                    a['open_ports'].append(entry)
                if svcstr and svcstr not in a['services']:
                    a['services'].append(svcstr)
                # risk scoring
                risky={
                    '21':('FTP exposed',8),'22':('SSH exposed',5),'23':('Telnet exposed',15),'25':('SMTP exposed',5),
                    '53':('DNS exposed',4),'80':('HTTP exposed',6),'110':('POP3 exposed',6),'111':('RPC exposed',8),
                    '135':('RPC/MSRPC exposed',10),'139':('NetBIOS exposed',10),'143':('IMAP exposed',6),
                    '389':('LDAP exposed',10),'443':('HTTPS exposed',4),'445':('SMB exposed',14),'512':('Rexec exposed',15),
                    '513':('Rlogin exposed',15),'514':('Rsh exposed',15),'1433':('MSSQL exposed',14),'1521':('Oracle DB exposed',12),
                    '2049':('NFS exposed',12),'2375':('Docker API exposed',18),'3306':('MySQL exposed',12),'3389':('RDP exposed',14),
                    '5432':('PostgreSQL exposed',12),'5900':('VNC exposed',14),'5985':('WinRM exposed',13),'6379':('Redis exposed',14),
                    '8080':('HTTP alt/admin panel potential',7),'8443':('HTTPS alt/admin panel potential',6),'9200':('Elasticsearch exposed',14),
                    '11211':('Memcached exposed',12),'27017':('MongoDB exposed',14)
                }
                if port in risky:
                    reason,score=risky[port]
                    if reason not in a['risk_reasons']:
                        a['risk_reasons'].append(reason); a['risk_score']+=score
                low=svcstr.lower()
                for kw,reason,score in [('anonymous','Anonymous access indicator',15),('default','Default config indicator',10),('vulnerab','Vulnerable service indicator',20),('expired','Expired certificate',6),('weak','Weak crypto/config',8)]:
                    if kw in low and reason not in a['risk_reasons']:
                        a['risk_reasons'].append(reason); a['risk_score']+=score
    except Exception:
        pass

# include findings-based boosts
findings_path=os.path.join(outdir,'logs','findings.json')
if os.path.exists(findings_path):
    try:
        data=json.load(open(findings_path))
        for f in data.get('findings',[]):
            sev=f.get('severity','info')
            asset=target
            # boost all known assets a bit if same target
            for a in assets.values():
                bump={'critical':10,'high':7,'medium':4,'low':2,'info':1}.get(sev,1)
                a['risk_score']+=0  # keep per-host scoring simple
        # if only one target host, attach top reasons
        for a in assets.values():
            if a['ip']==target or a['hostname']==target:
                highs=[f for f in data.get('findings',[]) if f.get('severity') in ('critical','high')]
                if highs and 'High/Critical findings detected' not in a['risk_reasons']:
                    a['risk_reasons'].append('High/Critical findings detected')
                    a['risk_score']+=min(25, 5*len(highs))
    except Exception:
        pass

# fallback single host
if not assets:
    assets[target]={"ip":target,"hostname":target,"status":"unknown","os":"","open_ports":[],"services":[],"risk_score":0,"risk_reasons":["No parsed Nmap XML found"]}

# finalize
rows=[]
for ip,a in assets.items():
    a['risk_score']=min(100, int(a['risk_score']))
    a['attackable']=a['risk_score']>=20 or len(a['open_ports'])>0
    a['open_ports_summary']=', '.join([p['port']+'/'+(p['service'] or 'tcp') for p in a['open_ports'][:30]])
    a['reasons_summary']='; '.join(a['risk_reasons'][:10])
    rows.append(a)
rows.sort(key=lambda x:(-x['risk_score'],-len(x['open_ports']),x['ip']))
os.makedirs(os.path.join(outdir,'logs'), exist_ok=True)
json_path=os.path.join(outdir,'logs','assets.json')
csv_path=os.path.join(outdir,'logs','assets.csv')
atk_json=os.path.join(outdir,'logs','attackable-assets.json')
atk_csv=os.path.join(outdir,'logs','attackable-assets.csv')
open(json_path,'w').write(json.dumps({'count':len(rows),'assets':rows}, indent=2))
with open(csv_path,'w',newline='') as f:
    w=csv.DictWriter(f, fieldnames=['ip','hostname','status','os','risk_score','attackable','open_ports_summary','reasons_summary'])
    w.writeheader()
    for r in rows: w.writerow({k:r.get(k,'') for k in w.fieldnames})
attackable=[r for r in rows if r.get('attackable')]
open(atk_json,'w').write(json.dumps({'count':len(attackable),'assets':attackable}, indent=2))
with open(atk_csv,'w',newline='') as f:
    w=csv.DictWriter(f, fieldnames=['ip','hostname','status','os','risk_score','open_ports_summary','reasons_summary'])
    w.writeheader()
    for r in attackable: w.writerow({k:r.get(k,'') for k in w.fieldnames})
# markdown summary
md=os.path.join(outdir,'network','attack_surface.md')
with open(md,'w') as f:
    f.write('# Attack Surface / Attackable Assets\n\n')
    f.write('| IP | Hostname | OS | Risk Score | Open Ports | Why Attackable |\n')
    f.write('|---|---|---|---:|---|---|\n')
    for r in rows[:200]:
        f.write(f"| {r['ip']} | {r.get('hostname','')} | {r.get('os','')} | {r['risk_score']} | {r.get('open_ports_summary','')} | {r.get('reasons_summary','')} |\n")
print(json_path)
PY
    ok "Asset inventory generated: $OUTDIR/logs/assets.json / attackable-assets.json"
    report_section_file "Attack Surface (Ranked Assets)" "$OUTDIR/network/attack_surface.md"
    report_append "### Asset Exports\n\n- \`logs/assets.json\` / \`logs/assets.csv\`\n- \`logs/attackable-assets.json\` / \`logs/attackable-assets.csv\`\n"
  fi
}

# =========================
# Per-target orchestration
# =========================
run_for_target() {
  local t="$1"
  TARGET="$t"
  normalize_target
  if is_excluded "$TARGET_HOST"; then
    warn "Target excluded by scope: $TARGET_HOST (skipping)"
    return 0
  fi

  # Re-init per-target workspace when multiple targets
  if [[ -n "${MULTI_TARGET:-}" ]]; then
    OUTDIR="$BASE_OUTDIR/$(sanitize_name "$TARGET_HOST")"
    mkdir -p "$OUTDIR"/{recon,network,web,vuln,enum,logs,screenshots,evidence}
    LOG_FILE="$OUTDIR/logs/pentest.log"
    REPORT_MD="$OUTDIR/report.md"
    REPORT_HTML="$OUTDIR/report.html"
    : > "$LOG_FILE"
    OPEN_TCP_PORTS=()
    WEB_TARGETS=()
  fi

  report_init

  # Tool inventory
  report_append "## Tool Inventory\n"
  report_append "**Available (${#AVAILABLE_TOOLS[@]}):** ${AVAILABLE_TOOLS[*]}\n"
  report_append "**Missing (${#MISSING_TOOLS[@]}):** ${MISSING_TOOLS[*]}\n"
  report_append "---\n"

  # progress counters
  PHASE_NUM=0
  case "$MODE" in
    network) PHASE_TOTAL=5 ;;
    web) PHASE_TOTAL=4 ;;
    full) PHASE_TOTAL=6 ;;
    assets) PHASE_TOTAL=5 ;;
    *) PHASE_TOTAL=5 ;;
  esac

  case "$MODE" in
    network)
      CURRENT_PHASE="recon";   PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Reconnaissance";    should_run_phase recon   && recon_passive
      CURRENT_PHASE="network"; PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Network scan";      should_run_phase network && network_scan
      CURRENT_PHASE="enum";    PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Service enum";      should_run_phase enum    && service_enum
      CURRENT_PHASE="vuln";    PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Vulnerability assessment"; should_run_phase vuln && vuln_scan
      CURRENT_PHASE="assets";  PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Attackable assets"; should_run_phase network && asset_surface_scan
      ;;
    web)
      CURRENT_PHASE="recon"; PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Reconnaissance"; should_run_phase recon && recon_passive
      # light port probe for common web ports to discover services
      CURRENT_PHASE="network"; PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Web port probe"
      if should_run_phase network && have nmap; then
        section "Phase 2 (Web mode): Quick port probe for web services"
        report_append "## 2. Quick Web Port Probe\n"
        local out="$OUTDIR/network"; mkdir -p "$out"
        local ping_flag=(); [[ "$NO_PING" == "true" ]] && ping_flag=(-Pn)
        run_cmd "Nmap web ports probe" "$out/nmap_web_ports.nmap" nmap "${ping_flag[@]}" $TIMING -sV -p "$WEB_PORTS" -oA "$out/nmap_web_ports" "$TARGET_HOST"
        report_section_file "Nmap Web Ports" "$out/nmap_web_ports.nmap"
        if [[ -f "$out/nmap_web_ports.nmap" ]]; then
          mapfile -t OPEN_TCP_PORTS < <(grep -E '^[0-9]+/tcp\s+open' "$out/nmap_web_ports.nmap" | awk -F/ '{print $1}' | sort -n | uniq || true)
        fi
      fi
      CURRENT_PHASE="web";  PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Web application scan"; should_run_phase web  && web_scan
      CURRENT_PHASE="vuln"; PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Vulnerability assessment"; should_run_phase vuln && vuln_scan
      ;;
    full)
      CURRENT_PHASE="recon";   PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Reconnaissance"; should_run_phase recon   && recon_passive
      CURRENT_PHASE="network"; PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Network scan";   should_run_phase network && network_scan
      CURRENT_PHASE="enum";    PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Service enum";   should_run_phase enum    && service_enum
      CURRENT_PHASE="web";     PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Web application scan"; should_run_phase web && web_scan
      CURRENT_PHASE="vuln";    PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Vulnerability assessment"; should_run_phase vuln && vuln_scan
      CURRENT_PHASE="assets";  PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Attackable assets"; should_run_phase network && asset_surface_scan
      ;;
    assets)
      CURRENT_PHASE="recon";   PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Reconnaissance"; should_run_phase recon   && recon_passive
      CURRENT_PHASE="network"; PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Network/host discovery & scan"; should_run_phase network && network_scan
      CURRENT_PHASE="enum";    PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Service enum";   should_run_phase enum    && service_enum
      CURRENT_PHASE="vuln";    PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Vulnerability assessment"; should_run_phase vuln && vuln_scan
      CURRENT_PHASE="assets";  PHASE_NUM=$((PHASE_NUM+1)); log "Progress [$PHASE_NUM/$PHASE_TOTAL]: Attackable assets ranking"; asset_surface_scan
      ;;
  esac

  report_finalize
  ok "Completed target: $TARGET_HOST"
  echo "  Report: $REPORT_MD" | tee -a "$LOG_FILE"
}

# =========================
# Main
# =========================
CURRENT_PHASE="init"
PHASE_NUM=0
PHASE_TOTAL=0

on_interrupt() {
  echo
  warn "Interrupted by user (Ctrl+C). Saving partial results..."
  if [[ -n "${REPORT_MD:-}" && -f "${REPORT_MD:-}" ]]; then
    report_append "\n---\n## Interrupted\nScan interrupted by user at $(date -Iseconds) during phase: ${CURRENT_PHASE}\n"
    report_finalize || true
  fi
  exit 130
}
trap on_interrupt INT TERM

phase_start() {
  CURRENT_PHASE="$1"
  PHASE_NUM=$((PHASE_NUM+1))
  section "[$PHASE_NUM/$PHASE_TOTAL] $1"
}

main() {
  if [[ $# -eq 0 ]]; then
    interactive_menu
  elif [[ $# -eq 1 && "$1" == "--menu" ]]; then
    interactive_menu
  else
    # Pre-scan for --config so config loads before CLI overrides
    local _i=1
    while [[ $_i -le $# ]]; do
      eval "local _a=\${$_i}"
      if [[ "$_a" == "--config" ]]; then
        eval "CONFIG_FILE=\${$((_i+1)):-}"
      fi
      _i=$((_i+1))
    done
    load_config
    parse_args "$@"
    banner
  fi
  validate_args
  authorization_gate
  check_dependencies
  setup_workspace

  log "Mode: $MODE | Intensity: $INTENSITY | Ports: $PORTS | Timing: $TIMING"
  log "SQLMap: $ENABLE_SQLMAP | Brute: $ENABLE_BRUTE | No-ping: $NO_PING"

  if [[ -n "$TARGETS_FILE" ]]; then
    MULTI_TARGET="1"
    BASE_OUTDIR="$OUTDIR"
    ok "Multi-target mode. Base output: $BASE_OUTDIR"
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="$(echo "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
      [[ -z "$line" || "$line" == \#* ]] && continue
      echo | tee -a "$LOG_FILE"
      section "====== TARGET: $line ======"
      run_for_target "$line"
    done < "$TARGETS_FILE"
    ok "All targets completed. Results in: $BASE_OUTDIR"
  else
    run_for_target "$TARGET"
    ok "All done. Results in: $OUTDIR"
  fi
}

main "$@"

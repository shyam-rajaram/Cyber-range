#!/bin/bash
#
# Zaffre Fashion Group - Identity Attack & Recovery Workshop
# Interactive menu for the identity attack chain demo
# For authorized OASIS lab / customer demo use only.
#
# v2: adds Phase 4 (ACL persistence), Phase 5 (Silver Ticket),
#     Phase 6 (GPO persistence) from the persistence expansion pack.
#

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_DIR="$LAB_DIR/scripts"
LOG_DIR="$LAB_DIR/logs"
LOOT_DIR="$LAB_DIR/loot"
WORDLIST_DIR="$LAB_DIR/wordlists"
mkdir -p "$LOG_DIR" "$LOOT_DIR"

# Lab environment (env-overridable)
export DOMAIN="zaffrefashiongroup.com"
export NETBIOS_DOMAIN="ZAFFREFASHION"
export DC_FQDN="ZF-DC1.zaffrefashiongroup.com"
export DC_HOSTNAME="ZF-DC1"
export DC_IP="10.0.2.31"
export FOOTHOLD_USER="sally.clickall"
export FOOTHOLD_PASS='P@ssw0rd'
export WORDLIST_LAB="$WORDLIST_DIR/lab-wordlist.txt"
export WORDLIST_FULL="/usr/share/wordlists/rockyou.txt"
export LAB_DIR SCRIPT_DIR LOG_DIR LOOT_DIR

banner() {
    clear
    cat << "EOF"
  ______      __  __            _____           _     _
 |__  / __ _ / _|/ _|_ __ ___  |  ___|_ _  ___ | |__ (_) ___  _ __
   / / / _` | |_| |_| '__/ _ \ | |_ / _` |/ __|| '_ \| |/ _ \| '_ \
  / /_| (_| |  _|  _| | |  __/ |  _| (_| |\__ \| | | | | (_) | | | |
 /____|\__,_|_| |_| |_|  \___| |_|  \__,_||___/|_| |_|_|\___/|_| |_|
                    Identity Attack & Recovery Workshop
EOF
    echo -e "${CYAN}==================================================${NC}"
    echo -e "${CYAN}   Domain: ${BOLD}$DOMAIN${NC}"
    echo -e "${CYAN}   DC:     ${BOLD}$DC_FQDN${NC} ${CYAN}($DC_IP)${NC}"
    echo -e "${CYAN}   Foothold: ${BOLD}$FOOTHOLD_USER${NC}"
    echo -e "${CYAN}==================================================${NC}"
    echo ""
}

show_menu() {
    banner
    echo -e "${YELLOW}Select an attack phase:${NC}"
    echo ""
    echo -e "  ${GREEN}1)${NC} Kerberoasting + Crack ${BOLD}(Credential Access)${NC}"
    echo -e "       Harvest svc_sql TGS hash and crack offline"
    echo ""
    echo -e "  ${GREEN}2)${NC} DCSync                ${BOLD}(Credential Extraction)${NC}"
    echo -e "       Dump krbtgt AES-256 master key from DC"
    echo ""
    echo -e "  ${GREEN}3)${NC} Golden Ticket         ${BOLD}(Persistence + Domain Takeover)${NC}"
    echo -e "       Forge Sally as Domain Admin - 10-year TGT"
    echo ""
    echo -e "  ${GREEN}4)${NC} ACL Persistence       ${BOLD}(Invisible Backdoor)${NC}"
    echo -e "       AdminSDHolder + DCSync rights - no groups touched"
    echo ""
    echo -e "  ${GREEN}5)${NC} Silver Ticket         ${BOLD}(Quiet Ticket)${NC}"
    echo -e "       Forge service ticket with machine key - zero KDC events"
    echo ""
    echo -e "  ${GREEN}6)${NC} GPO Persistence       ${BOLD}(Domain-Wide Execution)${NC}"
    echo -e "       Create + link real GPO with startup script"
    echo ""
    echo -e "  ${RED}p)${NC} Post-Exploit: SYSVOL Ransomware Drop"
    echo -e "       Plant ransomware artifacts on SYSVOL (IRE contamination)"
    echo ""
    echo -e "  ${GREEN}s)${NC} Save pre-ADFR state ${BOLD}(run BEFORE Rubrik AD Forest Recovery)${NC}"
    echo -e "       Preserves Golden Ticket + krbtgt hash for post-recovery proof"
    echo ""
    echo -e "  ${GREEN}v)${NC} Verify recovery    ${BOLD}(run AFTER Rubrik AD Forest Recovery)${NC}"
    echo -e "       Tests 1-2: Golden Ticket dead. Test 3: ACL backdoor cleared?"
    echo ""
    echo -e "  ${CYAN}c)${NC} Connectivity check (ping DC + resolve FQDN)"
    echo -e "  ${CYAN}l)${NC} List lab state (loot & logs)"
    echo -e "  ${CYAN}r)${NC} Reset lab state (clears loot/)"
    echo -e "  ${RED}q)${NC} Quit"
    echo ""
}

connectivity_check() {
    banner
    echo -e "${YELLOW}[*] Testing DC connectivity...${NC}"
    echo ""
    echo -e "${CYAN}  Ping $DC_IP:${NC}"
    ping -c 2 -W 2 "$DC_IP" 2>&1 | tail -4
    echo ""
    echo -e "${CYAN}  Resolve $DC_FQDN:${NC}"
    getent hosts "$DC_FQDN" || echo -e "${RED}  Cannot resolve. Add to /etc/hosts.${NC}"
    echo ""
    echo -e "${CYAN}  Kerberos port (88/tcp):${NC}"
    (echo > /dev/tcp/$DC_IP/88) 2>/dev/null && echo "  OPEN" || echo -e "${RED}  CLOSED${NC}"
    echo -e "${CYAN}  LDAP port (389/tcp):${NC}"
    (echo > /dev/tcp/$DC_IP/389) 2>/dev/null && echo "  OPEN" || echo -e "${RED}  CLOSED${NC}"
    echo -e "${CYAN}  SMB port (445/tcp):${NC}"
    (echo > /dev/tcp/$DC_IP/445) 2>/dev/null && echo "  OPEN" || echo -e "${RED}  CLOSED${NC}"
    echo ""
    echo -e "${CYAN}  Clock sync (Kerberos requires <5min skew):${NC}"
    echo -e "    Kali:  $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    DC_TIME=$(sudo net time -S "$DC_IP" 2>/dev/null)
    [[ -n "$DC_TIME" ]] && echo -e "    DC:    $DC_TIME" || echo -e "    DC:    (net time unavailable - install samba-common-bin)"
    echo ""
    read -p "Press Enter to return to menu..."
}

run_phase() {
    local script="$1"
    local phase_name="$2"
    local logfile="$LOG_DIR/$(date +%Y%m%d-%H%M%S)-${phase_name}.log"

    if [[ ! -x "$SCRIPT_DIR/$script" ]]; then
        echo -e "${RED}[!] $SCRIPT_DIR/$script not found or not executable.${NC}"
        echo -e "${YELLOW}    Run: chmod +x $SCRIPT_DIR/*.sh${NC}"
        read -p "Press Enter to continue..."
        return 1
    fi

    echo -e "${YELLOW}[+] Launching: $phase_name${NC}"
    echo -e "${CYAN}    Log: $logfile${NC}"
    echo ""
    bash "$SCRIPT_DIR/$script" 2>&1 | tee "$logfile"
    echo ""
    echo -e "${GREEN}[+] Phase complete. Log saved to $logfile${NC}"
    read -p "Press Enter to return to menu..."
}

show_state() {
    banner
    echo -e "${BOLD}Loot directory ($LOOT_DIR):${NC}"
    ls -la "$LOOT_DIR" 2>/dev/null | grep -v '^total' || echo "  (empty)"
    echo ""
    echo -e "${BOLD}Recent logs ($LOG_DIR):${NC}"
    ls -lt "$LOG_DIR" 2>/dev/null | head -6 | grep -v '^total' || echo "  (empty)"
    echo ""
    read -p "Press Enter to return to menu..."
}

reset_state() {
    echo ""
    read -p "This will clear all loot files. Continue? (y/N): " confirm
    if [[ "$confirm" =~ ^[yY]$ ]]; then
        rm -rf "$LOOT_DIR"/*
        unset KRB5CCNAME
        echo -e "${GREEN}[+] Loot cleared.${NC}"
    else
        echo -e "${YELLOW}[!] Cancelled.${NC}"
    fi
    sleep 1
}

while true; do
    show_menu
    read -p "Choice: " choice
    case "$choice" in
        1) run_phase "01-kerberoast.sh"      "kerberoast" ;;
        2) run_phase "02-dcsync.sh"          "dcsync" ;;
        3) run_phase "03-golden-ticket.sh"   "golden-ticket" ;;
        4) run_phase "04-acl-persistence.sh" "acl-persistence" ;;
        5) run_phase "05-silver-ticket.sh"   "silver-ticket" ;;
        6) run_phase "06-gpo-persistence.sh" "gpo-persistence" ;;
        p|P) run_phase "post-sysvol-drop.sh" "sysvol-drop" ;;
        s|S) run_phase "save-pre-adfr.sh"    "save-pre-adfr" ;;
        v|V) run_phase "verify-recovery.sh"  "verify-recovery" ;;
        c|C) connectivity_check ;;
        l|L) show_state ;;
        r|R) reset_state ;;
        q|Q) echo -e "${RED}[!] Exiting.${NC}"; exit 0 ;;
        *) echo -e "${RED}[!] Invalid selection.${NC}"; sleep 1 ;;
    esac
done

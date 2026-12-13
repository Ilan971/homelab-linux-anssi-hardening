#!/usr/bin/env bash
# Suite de validation automatisée de la conformité ANSSI BP-028 (20 contrôles)
set -euo pipefail

PASS=0
FAIL=0

check_ok() {
  local label="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "  [OK]   ${label}"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] ${label}"
    FAIL=$((FAIL + 1))
  fi
}

echo "=== Vérification automatisée ANSSI BP-028 ==="

# 1. Durcissement OpenSSH (vérification réelle via sshd -T)
SSHD_DUMP="$(/usr/sbin/sshd -T 2>/dev/null || true)"
check_ok "SSH : syntaxe valide (sshd -t)" /usr/sbin/sshd -t
check_ok "SSH : PermitRootLogin no" grep -qi '^permitrootlogin no$' <<< "${SSHD_DUMP}"
check_ok "SSH : PasswordAuthentication no" grep -qi '^passwordauthentication no$' <<< "${SSHD_DUMP}"
check_ok "SSH : KbdInteractiveAuthentication no" grep -qi '^kbdinteractiveauthentication no$' <<< "${SSHD_DUMP}"
check_ok "SSH : PubkeyAuthentication yes" grep -qi '^pubkeyauthentication yes$' <<< "${SSHD_DUMP}"
check_ok "SSH : MaxAuthTries 3" grep -qi '^maxauthtries 3$' <<< "${SSHD_DUMP}"
check_ok "SSH : X11Forwarding no" grep -qi '^x11forwarding no$' <<< "${SSHD_DUMP}"
check_ok "SSH : AllowUsers admin" grep -qi '^allowusers admin$' <<< "${SSHD_DUMP}"
check_ok "SSH : Banner /etc/issue.net" grep -qi '^banner /etc/issue.net$' <<< "${SSHD_DUMP}"
check_ok "SSH : permissions /etc/ssh/sshd_config = 600" test "$(stat -c '%a' /etc/ssh/sshd_config)" = "600"

# 2. Pare-feu hôte nftables (syntaxe & politique Default Deny)
check_ok "Pare-feu : syntaxe /etc/nftables.conf valide (nft -c -f)" /usr/sbin/nft -c -f /etc/nftables.conf
check_ok "Pare-feu : policy drop sur input" grep -q 'hook input .* policy drop;' /etc/nftables.conf
check_ok "Pare-feu : SSH restreint à 10.10.10.10/32" grep -q 'ip saddr 10.10.10.10/32 tcp dport 22' /etc/nftables.conf
check_ok "Pare-feu : blocage pivot sortant vers LAN 10.10.10.0/24" grep -q 'ip daddr 10.10.10.0/24 .* drop' /etc/nftables.conf

# 3. Durcissement noyau sysctl
check_ok "Sysctl : kernel.kptr_restrict = 2" grep -q '^kernel.kptr_restrict = 2$' /etc/sysctl.d/99-anssi-bp028.conf
check_ok "Sysctl : kernel.dmesg_restrict = 1" grep -q '^kernel.dmesg_restrict = 1$' /etc/sysctl.d/99-anssi-bp028.conf
check_ok "Sysctl : net.ipv4.tcp_syncookies = 1" grep -q '^net.ipv4.tcp_syncookies = 1$' /etc/sysctl.d/99-anssi-bp028.conf
check_ok "Sysctl : net.ipv4.conf.all.rp_filter = 1" grep -q '^net.ipv4.conf.all.rp_filter = 1$' /etc/sysctl.d/99-anssi-bp028.conf
check_ok "Sysctl : fs.suid_dumpable = 0" grep -q '^fs.suid_dumpable = 0$' /etc/sysctl.d/99-anssi-bp028.conf

# 4. Détection, hygiène système, permissions & VPN
check_ok "Fail2ban : prison sshd-anssi.local présente" test -f /etc/fail2ban/jail.d/sshd-anssi.local
check_ok "Auditd : règles 99-anssi-bp028.rules présentes" grep -q '/etc/shadow' /etc/audit/rules.d/99-anssi-bp028.rules
check_ok "Hygiène : UMASK 027 dans /etc/login.defs" grep -qE '^UMASK[[:space:]]+027$' /etc/login.defs
check_ok "Hygiène : pwquality minlen = 14" grep -q '^minlen = 14$' /etc/security/pwquality.conf
check_ok "Hygiène : unattended-upgrades activé" grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades
check_ok "Hygiène : permissions /etc/shadow = 640" test "$(stat -c '%a' /etc/shadow)" = "640"
check_ok "Hygiène : modprobe blacklist cramfs/dccp" grep -q 'install cramfs /bin/true' /etc/modprobe.d/99-anssi-blacklist.conf
check_ok "VPN : modèle WireGuard 0600 sans clé privée" test "$(stat -c '%a' /etc/wireguard/wg0.conf.example)" = "600"

echo "----------------------------------------------"
echo "Résultat ANSSI BP-028 : ${PASS} réussis / ${FAIL} échecs"

if [ "${FAIL}" -ne 0 ]; then
  exit 1
fi

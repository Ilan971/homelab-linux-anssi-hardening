#!/bin/sh
# Configure la matrice de flux pare-feu nftables (Default Deny en input ET forward) sur fw-router
set -eu

nft -f - <<'EOF'
flush ruleset

table inet homelab_fw {
    chain input {
        type filter hook input priority filter; policy drop;

        # Boucle locale et réponses aux connexions établies
        iifname "lo" accept
        ct state established,related accept
        ct state invalid counter drop

        # Bloque et comptabilise toute tentative d'accès direct au routeur (ex. DMZ -> fw-router)
        counter log prefix "[FW-ROUTER-INPUT-DROP] " drop
    }

    chain forward {
        type filter hook forward priority filter; policy drop;

        # Connexions déjà établies et associées
        ct state established,related accept
        ct state invalid counter drop

        # Règle 1 : LAN Admin (10.10.10.10) -> DMZ Web (10.10.20.10) sur SSH (22) et HTTPS (443)
        ip saddr 10.10.10.10 ip daddr 10.10.20.10 tcp dport { 22, 443 } ct state new counter accept

        # Règle 2 : LAN Admin (10.10.10.10) -> SEC SIEM (10.10.30.10) sur Dashboard HTTPS (443)
        ip saddr 10.10.10.10 ip daddr 10.10.30.10 tcp dport 443 ct state new counter accept

        # Règle 3 : DMZ Web (10.10.20.10) -> SEC SIEM (10.10.30.10) UNIQUEMENT port agent Wazuh (1514)
        ip saddr 10.10.20.10 ip daddr 10.10.30.10 tcp dport 1514 ct state new counter accept

        # Règle 4 : Blocage explicite + compteur de tout pivot DMZ -> LAN Admin
        ip saddr 10.10.20.0/24 ip daddr 10.10.10.0/24 counter log prefix "[FW-DMZ-TO-LAN-BLOCK] " drop

        # Règle 5 : Blocage explicite + compteur de tout autre flux non autorisé (Default Deny)
        counter log prefix "[FW-DEFAULT-DROP] " drop
    }
}
EOF

echo "Matrice pare-feu nftables Default Deny (input + forward) chargée sur fw-router."
nft list ruleset

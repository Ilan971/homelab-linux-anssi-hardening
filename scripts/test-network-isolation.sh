#!/usr/bin/env bash
# Vérifie en direct le cloisonnement réseau 3 zones (LAN / DMZ / SEC) via fw-router nftables
set -euo pipefail

REPORT_DIR="${1:-network-proof}"
mkdir -p "${REPORT_DIR}"

echo "=== Démarrage capture tcpdump sur fw-router ==="
docker exec -d homelab-fw-router sh -c \
  "tcpdump -i any -nn -c 40 'tcp port 22 or tcp port 443 or tcp port 1514' > /tmp/tcpdump.txt 2>&1"
sleep 1

assert_allow() {
  local label="$1"
  local container="$2"
  local target_ip="$3"
  local target_port="$4"
  echo -n "Test AUTORISÉ  | ${label} ... "
  if docker exec "${container}" nc -z -w 3 "${target_ip}" "${target_port}"; then
    echo "PASS (connexion acceptée ✅)"
  else
    echo "FAIL (flux légitime bloqué ❌)"
    exit 1
  fi
}

assert_block() {
  local label="$1"
  local container="$2"
  local target_ip="$3"
  local target_port="$4"
  echo -n "Test BLOQUÉ    | ${label} ... "
  if docker exec "${container}" nc -z -w 2 "${target_ip}" "${target_port}"; then
    echo "FAIL (pivot non bloqué ❌)"
    exit 1
  else
    echo "PASS (flux bloqué par Default Deny ✅)"
  fi
}

# Flux légitimes autorisés par la matrice
assert_allow "LAN Admin (10.10.10.10) -> DMZ Web (10.10.20.10:22)" homelab-admin-lan 10.10.20.10 22
assert_allow "LAN Admin (10.10.10.10) -> DMZ Web (10.10.20.10:443)" homelab-admin-lan 10.10.20.10 443
assert_allow "LAN Admin (10.10.10.10) -> SEC SIEM GUI (10.10.30.10:443)" homelab-admin-lan 10.10.30.10 443
assert_allow "DMZ Web (10.10.20.10) -> SEC SIEM Agent (10.10.30.10:1514)" homelab-dmz-web 10.10.30.10 1514

# Flux interdits (tentatives de pivot latéral + accès direct au routeur)
assert_block "PIVOT INTERDIT : DMZ Web (10.10.20.10) -> LAN Admin (10.10.10.10:22)" homelab-dmz-web 10.10.10.10 22
assert_block "PIVOT INTERDIT : DMZ Web (10.10.20.10) -> SEC SIEM SSH (10.10.30.10:22)" homelab-dmz-web 10.10.30.10 22
assert_block "PIVOT INTERDIT : DMZ Web (10.10.20.10) -> SEC SIEM GUI (10.10.30.10:443)" homelab-dmz-web 10.10.30.10 443
assert_block "ACCÈS INTERDIT : LAN Admin (10.10.10.10) -> SEC SIEM SSH (10.10.30.10:22)" homelab-admin-lan 10.10.30.10 22
assert_block "ACCÈS DIRECT INTERDIT : DMZ Web (10.10.20.10) -> fw-router (10.10.20.100:22)" homelab-dmz-web 10.10.20.100 22

echo "=== Vérification exécution non-root des services socat (uid=10001 netnode) ==="
if ! docker exec homelab-dmz-web ps -o user,comm | grep -qE '^[[:space:]]*(netnode|10001)[[:space:]]+socat1?$'; then
  echo "ERREUR : socat ne tourne pas sous l'utilisateur non-root netnode !"
  exit 1
fi
echo "Services socat vérifiés en non-root (netnode) ✅"

sleep 1

echo "=== Vérification des compteurs DROP nftables sur fw-router ==="
NFT_DUMP="$(docker exec homelab-fw-router nft list ruleset)"
printf '%s\n' "${NFT_DUMP}" | tee "${REPORT_DIR}/nftables-counters.txt"

# Vérifier que la règle de blocage DMZ -> LAN ET input routeur ont bien intercepté des paquets
if ! grep -E 'ip saddr 10\.10\.20\.0/24 ip daddr 10\.10\.10\.0/24 counter packets [1-9]' <<< "${NFT_DUMP}"; then
  echo "ERREUR : le compteur de blocage DMZ -> LAN est resté à 0 !"
  exit 1
fi

if ! grep -E 'counter packets [1-9].*FW-ROUTER-INPUT-DROP' <<< "${NFT_DUMP}"; then
  echo "ERREUR : le compteur de blocage input sur fw-router est resté à 0 !"
  exit 1
fi

docker exec homelab-fw-router sh -c "pkill tcpdump 2>/dev/null || true; cat /tmp/tcpdump.txt 2>/dev/null || true" \
  > "${REPORT_DIR}/tcpdump-capture.txt"

echo "Cloisonnement 3 zones + blocage de pivot DMZ -> LAN vérifiés avec succès ✅"

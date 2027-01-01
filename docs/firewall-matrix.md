# Matrice de Flux Pare-feu — Architecture 3 Zones (OPNsense / `nftables`)

Politique globale : **Default Deny** (`policy drop` sur toute connexion non explicitement autorisée, journalisation des refus).

| ID | Zone Source | IP Source | Zone Destination | IP Destination | Protocole / Port | Action | Justification sécurité |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **F1** | LAN Admin | `10.10.10.10/32` | DMZ Web | `10.10.20.10/32` | `TCP/22` | **ALLOW** | Administration SSH / exécution Ansible depuis le poste admin uniquement |
| **F2** | LAN Admin | `10.10.10.10/32` | DMZ Web | `10.10.20.10/32` | `TCP/443` | **ALLOW** | Test et supervision HTTPS du service web DMZ |
| **F3** | LAN Admin | `10.10.10.10/32` | SEC SIEM | `10.10.30.10/32` | `TCP/443` | **ALLOW** | Accès au tableau de bord SIEM (Wazuh) réservé à l'administrateur |
| **F4** | DMZ Web | `10.10.20.10/32` | SEC SIEM | `10.10.30.10/32` | `TCP/1514` | **ALLOW** | Transfert réel des journaux sécurité `rsyslog` en TCP uniquement (pas de SSH ni GUI) |
| **F5** | VPN WireGuard | `10.10.40.10/32` | LAN / DMZ | `10.10.10.10`, `10.10.20.10` | `TCP/22`, `443` | **ALLOW** | Administration distante chiffrée sans exposer SSH sur le WAN |
| **F6** | **DMZ Web** | `10.10.20.0/24` | **LAN Admin** | `10.10.10.0/24` | `ANY` | **DROP + LOG** | **Cloisonnement anti-pivot latéral DMZ → LAN** (`[FW-DMZ-TO-LAN-BLOCK]`) |
| **F7** | **DMZ Web** | `10.10.20.0/24` | **SEC SIEM** | `10.10.30.0/24` | `TCP/22`, `443`, `ANY != 1514` | **DROP + LOG** | Empêche un attaquant en DMZ d'accéder ou d'altérer le SIEM |
| **F8** | **ANY** | `ANY` | **ANY** | `ANY` | `ANY` | **DROP + LOG** | Rejet implicite par défaut (`[FW-DEFAULT-DROP]`) |

## Vérification automatisée

Cette matrice est implémentée dans [`scripts/setup-router-nftables.sh`](../scripts/setup-router-nftables.sh) et testée flux par flux à chaque exécution de **Gate 4** via [`scripts/test-network-isolation.sh`](../scripts/test-network-isolation.sh) (avec vérification des compteurs `DROP` et capture `tcpdump`).

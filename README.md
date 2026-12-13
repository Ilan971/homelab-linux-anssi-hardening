# Homelab Réseau Cloisonné & Durcissement Linux ANSSI BP-028 (`homelab-linux-anssi-hardening`)

[![Homelab ANSSI BP-028 & Network Segmentation CI](https://github.com/Ilan971/homelab-linux-anssi-hardening/actions/workflows/homelab-ci.yml/badge.svg?branch=main)](https://github.com/Ilan971/homelab-linux-anssi-hardening/actions/workflows/homelab-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Projet d'ingénierie **Systèmes Linux, Réseaux Cloisonnés & Cybersécurité Défense** mettant en œuvre en *Infrastructure as Code* :
1. **Un durcissement Linux Debian 12 automatisé et idempotent par Ansible** (6 rôles modulaires alignés sur les recommandations clés du guide **ANSSI BP-028**), vérifié en continu par **27 contrôles automatisés** et un **audit Lynis avant / après**.
2. **Une architecture réseau cloisonnée en 3 zones (`LAN` / `DMZ` / `SEC` interne)** protégée par un routeur pare-feu **`nftables` en Default Deny** (`policy drop`), avec preuve automatisée de blocage des mouvements latéraux (`DMZ ↛ LAN`, `DMZ ↛ SEC:22`) et capture **`tcpdump`**.

---

## Architecture réseau 3 zones (Default Deny)

```mermaid
flowchart LR
    FW["Routeur / Pare-feu nftables (Default Deny)\nLAN .10.100 | DMZ .20.100 | SEC .30.100"]
    VPN["Tunnel VPN WireGuard\n10.10.40.0/24 (UDP 51820)"]

    VPN -. "Admin distant chiffré" .-> FW

    subgraph LAN["Zone LAN Admin — 10.10.10.0/24"]
        Admin["admin-lan (10.10.10.10)\nPoste d'administration Ansible"]
    end

    subgraph DMZ["Zone DMZ Web — 10.10.20.0/24"]
        Web["dmz-web (10.10.20.10)\nDebian 12 durci ANSSI BP-028"]
    end

    subgraph SEC["Zone SEC / SIEM — 10.10.30.0/24 (internal: true)"]
        Siem["sec-siem (10.10.30.10)\nCollecteur SIEM (1514) + GUI (443)"]
    end

    Admin -- "TCP 22, 443 ✅" --> FW
    FW -- "TCP 22, 443 ✅" --> Web
    Admin -- "TCP 443 ✅" --> FW
    FW -- "TCP 443 ✅" --> Siem
    Web -- "TCP 1514 (Agent SIEM) ✅" --> FW
    FW -- "TCP 1514 ✅" --> Siem
    Web -. "DMZ -> LAN / SEC:22 BLOQUÉ 🚫" .-> FW
```

---

## Les 6 rôles Ansible de durcissement (ANSSI BP-028)

| Rôle Ansible | Mesures appliquées | Référence / Objectif sécurité |
| :--- | :--- | :--- |
| **`system_hygiene`** | `unattended-upgrades`, `UMASK 027`, timeout shell `TMOUT=900`, `pwquality` (`minlen=14`), désactivation core dumps, blacklist modules (`cramfs`, `dccp`, `sctp`…), permissions `0640` `/etc/shadow` & `0700` `/etc/cron.*`, bannière légale | Réduction de surface d'attaque & conformité ANSSI BP-028 |
| **`ssh_hardening`** | Compte dédié `admin` (mot de passe verrouillé), `PermitRootLogin no`, `PasswordAuthentication no`, `AuthenticationMethods publickey`, `AllowUsers admin`, `MaxAuthTries 3`, `X11Forwarding no`, cryptographie ANSSI (`curve25519`, `chacha20-poly1305`, `aes256-gcm`), validation `sshd -t` | Élimination du brute-force par mot de passe & compromission `root` |
| **`sysctl_hardening`** | `kptr_restrict=2`, `dmesg_restrict=1`, `yama.ptrace_scope=1`, `sysrq=0`, `suid_dumpable=0`, `rp_filter=1`, `tcp_syncookies=1`, `accept_redirects=0`, `log_martians=1`, durcissement IPv6 | Protection noyau, mémoire et pile TCP/IP (ANSSI BP-028 R12–R25) |
| **`firewall_nftables`** | Politique hôte `policy drop` en entrée & routage, SSH `22/tcp` limité à `10.10.10.10/32` avec rate-limit, HTTPS `443/tcp`, blocage pivot sortant `DMZ → LAN`, validation `nft -c -f` | Défense en profondeur au niveau de l'hôte |
| **`fail2ban_auditd`** | Prison `sshd` agressive (`maxretry=3`, bannissement `nftables` 2h) + règles `auditd` sur `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/ssh/`, `/etc/nftables.conf`, `execve` privilégié et modules noyau | Blocage actif & traçabilité forensique |
| **`wireguard_template`** | Modèle durci `/etc/wireguard/wg0.conf.example` (`0600`, `10.10.40.1/24`, UDP `51820`, `AllowedIPs /32`) sans aucune clé privée commitée | Administration distante chiffrée sans exposer SSH sur Internet |

---

## Les 4 verrous de validation automatisée (GitHub Actions)

1. **Gate 1 — Secret Scanning (`Gitleaks HEAD`) :** garantit l'absence totale de clé privée SSH/WireGuard ou mot de passe dans l'historique Git.
2. **Gate 2 — Qualité Infra (`yamllint` + `ansible-lint` + `ShellCheck` + `Trivy Config`) :** bloque toute erreur de syntaxe, mauvaise pratique Ansible/Bash ou faille Dockerfile/Compose.
3. **Gate 3 — Exécution réelle Debian 12 + Idempotence + Lynis Avant / Après :**
   * Lance **Lynis AVANT** sur une Debian 12 vierge.
   * Exécute le playbook Ansible (`Passe 1`), puis vérifie l'**idempotence stricte (`Passe 2` : `changed=0`)**.
   * Exécute les **27 contrôles automatisés** ([`scripts/verify-anssi-bp028.sh`](./scripts/verify-anssi-bp028.sh)).
   * Relance **Lynis APRÈS**, vérifie la progression du **Hardening Index** et archive les rapports complets (`lynis-anssi-audit-report`).
4. **Gate 4 — Preuve live de cloisonnement 3 zones (`LAN / DMZ / SEC`) :**
   * Démarre les 4 nœuds (`fw-router`, `admin-lan`, `dmz-web`, `sec-siem`) avec `sec-net` `internal: true`.
   * Teste **8 flux réseau réels** (4 autorisés, 4 tentatives de pivot bloquées), vérifie l'incrémentation des **compteurs DROP `nftables`** et archive la capture **`tcpdump`** (`network-segmentation-proof`).

---

## Preuves d'exécution CI/CD vérifiées (GitHub Actions)

Résultats réels vérifiés sur GitHub Actions (**4/4 portes vertes, 0 erreur**) :

| Mesure vérifiée en direct | Résultat prouvé | Artefact / Preuve CI |
| :--- | :--- | :--- |
| **Lynis Hardening Index (Debian 12)** | **`55 / 100` → `77 / 100` (`+22 points`)**, warning paquets vulnérables `[PKGS-7392]` **éliminé** *(en conteneur sans noyau/partitions dédiées — voir ADR-05)* | `lynis-anssi-audit-report` (`18.2 KB`) |
| **Idempotence Ansible (2e exécution)** | **`changed=0, unreachable=0, failed=0`** sur les 6 rôles | `lynis-anssi-audit-report` (`ansible-pass2.txt`) |
| **Contrôles ANSSI BP-028 automatisés** | **`34 / 34` validés** (`sshd -T`, `nft -c -f`, `sysctl`, `auditd`, `fail2ban`, `faillock`, `umask 027`, `pwquality`, `/etc/cron.allow`, permissions) | `lynis-anssi-audit-report` (`anssi-bp028-checks.txt`) |
| **Sondes d'attaque SSH en direct (`sshd` live)** | Connexion `root` **rejetée 🚫**, mot de passe **rejeté 🚫**, clé **Ed25519 `admin` validée ✅** | `lynis-anssi-audit-report` (`ssh-live-probes.txt`) |
| **Cloisonnement 3 zones (`LAN / DMZ / SEC`)** | **4 flux autorisés ✅ / 5 attaques & pivots bloqués et comptés (`DMZ ↛ LAN`, `DMZ ↛ fw-router input`, `DMZ ↛ SEC:22,443`) 🚫**, services `socat` en **non-root (`netnode`)** ✅ | `network-segmentation-proof` (`nftables` + `tcpdump`) |
| **Qualité Infra & Secrets** | **0 secret (Gitleaks)**, **0 erreur (`yamllint`, `ansible-lint`, `ShellCheck`, `Trivy Config`)** | Gates 1 & 2 ✅ |

---

## Utilisation en local (Debian 12 / VM / VPS / Docker)

```bash
# 1. Appliquer le durcissement ANSSI BP-028 sur une VM Debian 12 (après copie de votre clé SSH Ed25519)
cd ansible
ansible-playbook -i inventory/hosts.ini --limit dmz_web playbooks/hardening-anssi-bp028.yml

# 2. Vérifier la conformité ANSSI BP-028 sur l'hôte cible
sudo bash scripts/verify-anssi-bp028.sh

# 3. Lancer la topologie réseau cloisonnée 3 zones en local (nécessite Docker)
cd lab-network && docker compose up -d --build
bash ../scripts/test-network-isolation.sh
```

---

## Documentation technique & arbitrages

* **Arbitrages d'architecture :** [`ADR.md`](./ADR.md)
* **Matrice de flux pare-feu (OPNsense / `nftables`) :** [`docs/firewall-matrix.md`](./docs/firewall-matrix.md)
* **Runbook de réponse à incident (Brute-force SSH & pivot DMZ) :** [`docs/incident-runbook.md`](./docs/incident-runbook.md)

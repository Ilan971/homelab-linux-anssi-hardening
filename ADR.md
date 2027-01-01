# Architecture Decision Records (ADR) — `homelab-linux-anssi-hardening`

Ce document justifie les principaux arbitrages techniques retenus pour ce laboratoire d'ingénierie systèmes, réseaux et sécurité Linux.

---

## ADR-01 — Automatisation par Ansible plutôt que configuration manuelle
* **Décision :** Encapsuler l'intégralité du durcissement Debian 12 dans 6 rôles Ansible modulaires (`system_hygiene`, `ssh_hardening`, `sysctl_hardening`, `firewall_nftables`, `fail2ban_auditd`, `wireguard_template`).
* **Justification :** Reproductibilité totale, versionnement Git, auditabilité en revue de code et garantie d'**idempotence** (`changed=0` sur la 2e passe vérifiée en CI).

## ADR-02 — Pare-feu `nftables` en Default Deny plutôt qu'iptables legacy
* **Décision :** Utiliser `nftables` (natif Debian 12) avec `policy drop` sur les chaînes `input` et `forward`, complété par un blocage explicite des pivots sortants `DMZ → LAN`.
* **Justification :** `nftables` remplace `iptables`/`ip6tables`, unifie IPv4/IPv6 dans une table `inet`, supporte la validation syntaxique atomique (`nft -c -f`) avant application et réduit le risque de coupure d'accès administrateur.

## ADR-03 — Cloisonnement 3 zones (`LAN / DMZ / SEC`) et `sec-net` interne
* **Décision :** Séparer strictement les flux d'administration (`10.10.10.0/24`), les services exposés (`10.10.20.0/24`) et la supervision SIEM (`10.10.30.0/24` sans sortie Internet directe via `internal: true`).
* **Justification :** Même en cas de compromission d'un service web en DMZ, le routeur `fw-router` bloque et comptabilise toute tentative de pivot vers le LAN Admin ou vers les ports SSH/HTTPS du SIEM. Seul le port de collecte `1514/TCP` est ouvert de la DMZ vers le collecteur `rsyslogd` non-root du SIEM : un serveur DMZ compromis peut expédier ses journaux d'alerte sans jamais pouvoir s'authentifier sur le SIEM pour effacer ses traces.

## ADR-04 — Authentification SSH exclusivement par clé publique (`AuthenticationMethods publickey`)
* **Décision :** Interdire `root` en SSH, désactiver l'authentification par mot de passe et restreindre les algorithmes aux courbes/chiffrements modernes conformes ANSSI (`curve25519`, `chacha20-poly1305`, `aes256-gcm`, `hmac-sha2-512-etm`).
* **Justification :** Neutralise les attaques par dictionnaire / credential stuffing même si Fail2ban est contourné par des IPs distribuées.

## ADR-05 — Validation continue en CI (Debian 12 + Lynis + Réseau live) & limites assumées du mode conteneur
* **Décision :** Exécuter le durcissement réel, l'idempotence Ansible, les 37 contrôles ANSSI BP-028, l'audit Lynis avant/après et le transfert réel `rsyslog` TCP `1514` à travers le réseau cloisonné dans GitHub Actions, tout en utilisant `homelab_is_container=true` uniquement pour sauter `sysctl --system` et `systemctl` qui dépendent du noyau hôte.
* **Justification :** Permet une preuve publique, reproductible et vérifiable à chaque commit sans dépendre d'un hyperviseur local. Les recommandations nécessitant un noyau/disque dédié (partitionnement séparé `/tmp`, `/var`, `/var/log` avec `noexec,nosuid,nodev`, Secure Boot, chiffrement LUKS) sont documentées pour le déploiement sur VM/VPS nu.

## ADR-06 — Zéro secret commité (modèle WireGuard `*.example` + Gitleaks)
* **Décision :** Ne jamais stocker de clé privée SSH ou WireGuard dans Git ; déployer uniquement un gabarit `wg0.conf.example` en mode `0600` et imposer Gitleaks en Gate 1 bloquante.
* **Justification :** Évite la compromission irréversible d'un tunnel VPN d'administration via l'historique Git.

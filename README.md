# Blindage de Serveur Linux & Réseau Isolé — Homelab Sécurité (`homelab-linux-anssi-hardening`)

[![Homelab ANSSI BP-028 & Network Segmentation CI](https://github.com/Ilan971/homelab-linux-anssi-hardening/actions/workflows/homelab-ci.yml/badge.svg?branch=main)](https://github.com/Ilan971/homelab-linux-anssi-hardening/actions/workflows/homelab-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

> **En une phrase simple :** ce projet fait deux choses automatiquement : il **blinde un serveur Linux** contre les piratages (selon les règles officielles françaises de l'**ANSSI**) et **découpe un réseau en 3 pièces fermées à clé**. Même si un pirate entre dans le site public, des portes blindées l'empêchent d'atteindre le réseau interne ou la surveillance.

---

## L'idée du réseau en 3 zones étanches

Imagine un bâtiment sécurisé avec **un vigile central** (le pare-feu `nftables`) qui **bloque tout par défaut** et n'ouvre que les passages strictement nécessaires :

```mermaid
flowchart LR
    FW["Vigile Central\nPare-feu nftables\n(Tout bloqué par défaut)"]

    subgraph LAN["1. Bureau Admin (10.10.10.0/24)"]
        Admin["Poste Administrateur\n(Gestion & Supervision)"]
    end

    subgraph DMZ["2. Zone Publique / DMZ (10.10.20.0/24)"]
        Web["Serveur Web Linux Debian 12\n(Blindé automatiquement)"]
    end

    subgraph SEC["3. Salle Surveillance (10.10.30.0/24 — Sans Internet)"]
        Siem["Serveur d'Alertes (SIEM)\nReçoit les journaux de sécurité"]
    end

    Admin -- "Gère le serveur web ✅" --> FW
    FW -- "Accès autorisé ✅" --> Web
    Admin -- "Consulte les alertes ✅" --> FW
    FW -- "Accès autorisé ✅" --> Siem
    Web -- "Envoie uniquement ses alertes ✅" --> FW
    FW -- "Port 1514 seul ✅" --> Siem
    Web -. "Tentative pirate vers Admin ou Routeur 🚫" .-> FW
```

---

## Ce que le projet automatise concrètement

### 1. Blindage automatique du serveur Linux (`Ansible` + guide `ANSSI BP-028`)
Au lieu de sécuriser un serveur à la main (ce qui est long et source d'erreurs), un **script automatique Ansible** applique **6 blocs de protection** en quelques secondes :
* **Accès verrouillé (SSH) :** impossible de se connecter en administrateur `root` ou avec un mot de passe classique — seule une **clé numérique personnelle (Ed25519)** fonctionne.
* **Pare-feu local (`nftables`) :** ferme toutes les portes inutiles et n'accepte la maintenance que depuis le poste Admin.
* **Vigile anti-intrusion (`Fail2ban`), boîte noire (`Auditd`) & envoi SIEM (`rsyslog`) :** bannit automatiquement après 3 mauvais essais, enregistre toute modification sensible et pousse les journaux d'authentification en TCP (`1514`) vers le serveur SIEM isolé.
* **Mises à jour & hygiène système :** corrige automatiquement les paquets vulnérables, verrouille les permissions des fichiers sensibles et bloque les ports USB/protocoles inutiles.
* **Accès distant chiffré (`WireGuard`) :** gabarit de tunnel VPN sécurisé (sans jamais stocker de clé privée dans Git).

### 2. Vérification automatique par preuves réelles (à chaque modification)
Le projet ne se contente pas de *dire* qu'il est sécurisé : **il se teste lui-même en direct** dans GitHub Actions sur un vrai serveur Linux Debian 12 et un vrai mini-réseau de 4 machines.

---

## Les preuves chiffrées (vérifiées en direct)

Résultats réels observables sur le **[Run #7 (`c613554`, 4/4 contrôles verts, 0 erreur)](https://github.com/Ilan971/homelab-linux-anssi-hardening/actions/runs/49162190652)** :

| Ce qui est testé en direct | Résultat vérifié | Preuve téléchargeable |
| :--- | :--- | :--- |
| **Note de sécurité du serveur (audit indépendant Lynis)** | Passe de **`55 / 100`** (vierge) à **`77 / 100`** (**`+22 points`**), 0 paquet vulnérable signalé | `lynis-anssi-audit-report` |
| **37 vérifications officielles ANSSI BP-028** | **`37 / 37` validées** (SSH, pare-feu, noyau, permissions, mises à jour, audit, transfert SIEM `rsyslog`) | `lynis-anssi-audit-report` |
| **Vraies tentatives d'intrusion SSH en direct** | Connexion `root` **refusée 🚫**, mot de passe **refusé 🚫**, clé Ed25519 Admin **acceptée ✅** | `lynis-anssi-audit-report` |
| **Test de répétabilité (idempotence Ansible)** | Lancer le script une 2e fois ne modifie rien (`changed=0`) : preuve d'automatisation propre | `lynis-anssi-audit-report` |
| **Test du réseau en 3 zones + collecte SIEM réelle** | **4 flux légitimes passent ✅**, **vrai transfert `rsyslog` TCP 1514 DMZ → SIEM vérifié ✅**, **5 tentatives de piratage bloquées et comptées** (`DMZ ↛ Admin`, `DMZ ↛ Routeur`, `DMZ ↛ SIEM SSH/GUI`) 🚫 | `network-segmentation-proof` (`siem-ingested-logs`, `nftables` + `tcpdump`) |
| **Qualité du code & absence de secrets** | **0 secret oublié (Gitleaks)**, **0 erreur (`ansible-lint`, `yamllint`, `ShellCheck`, `Trivy`)** | Gates 1 & 2 ✅ |

---

## Lancer le projet (Linux / VM / Docker)

```bash
# 1. Appliquer le blindage automatique sur un serveur Debian 12
cd ansible
ansible-playbook -i inventory/hosts.ini --limit dmz_web playbooks/hardening-anssi-bp028.yml

# 2. Vérifier les 37 points de conformité ANSSI
sudo bash scripts/verify-anssi-bp028.sh

# 3. Tester le réseau cloisonné en 3 zones (avec Docker)
cd lab-network && docker compose up -d --build
bash ../scripts/test-network-isolation.sh
```

---

## Documentation détaillée (pour les entretiens techniques)

* **Pourquoi ces choix techniques ?** [`ADR.md`](./ADR.md)
* **Tableau complet des règles du pare-feu :** [`docs/firewall-matrix.md`](./docs/firewall-matrix.md)
* **Procédure en cas d'alerte intrusion (Runbook) :** [`docs/incident-runbook.md`](./docs/incident-runbook.md)

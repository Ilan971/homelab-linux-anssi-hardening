# Runbook d'Incident — Tentative de Brute-force SSH & Pivot Latéral DMZ → LAN

## 1. Contexte & Indicateurs d'Alerte (MITRE ATT&CK)

* **Tactiques visées :** `T1110` (*Brute Force — SSH*) et `T1021.004` (*Lateral Movement — Remote Services SSH*).
* **Sources de détection :**
  * Logs OpenSSH (`LogLevel VERBOSE`, `/var/log/auth.log`)
  * Prison **Fail2ban** (`sshd`, bannissement automatique `nftables` après 3 échecs en 10 min)
  * Règles **Auditd** (`/etc/audit/rules.d/99-anssi-bp028.rules`, clés `sshd_config`, `identity`, `setuid_exec`)
  * Logs pare-feu **`nftables`** (`[FW-DMZ-TO-LAN-BLOCK]` et `[NFT-INPUT-DROP]`)

## 2. Qualification rapide (5 minutes)

```bash
# 1. Vérifier les IPs bannies par Fail2ban sur SSH
sudo fail2ban-client status sshd

# 2. Inspecter les compteurs de blocage pare-feu nftables
sudo nft list ruleset | grep -E 'BLOCK|DROP|packets'

# 3. Rechercher les tentatives SSH refusées et les événements Auditd critiques
sudo grep -E 'Failed|Invalid user|Accepted' /var/log/auth.log | tail -n 30
sudo ausearch -k sshd_config -k identity -k setuid_exec -ts recent
```

## 3. Endiguement & Remédiation

1. **Vérifier l'absence de compromission :** confirmer qu'aucune session `Accepted publickey` inconnue n'apparaît dans `/var/log/auth.log` et qu'aucun compte ou clé SSH non autorisé n'a été ajouté (`/etc/passwd`, `/home/admin/.ssh/authorized_keys`).
2. **Isoler si nécessaire :** si l'hôte DMZ présente un comportement suspect, couper les règles sortantes dans `fw-router` (maintenir `DMZ → LAN` bloqué) et capturer les preuves mémoire/logs avant reconstruction.
3. **Reconstruire proprement par code :** redéployer une instance Debian 12 vierge et ré-exécuter le playbook idempotent `ansible/playbooks/hardening-anssi-bp028.yml`, puis valider avec `scripts/verify-anssi-bp028.sh`.

## 4. Retour d'expérience (Post-Mortem)

* Documenter la chronologie (horodatage UTC, IP source, règle pare-feu déclenchée).
* Vérifier que la règle de blocage est bien couverte par un test automatisé dans `scripts/test-network-isolation.sh`.

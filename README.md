# 🔥 fw-analyzer

Analyseur de règles pare-feu iptables/ufw sous Linux — projet éducatif réalisé dans le cadre du Bac Pro CIEL.

## Fonctionnalités

- Lecture et analyse des règles `iptables` (politiques par défaut, règles permissives)
- Vérification du statut UFW
- Scan des ports en écoute (`ss`/`netstat`) avec identification du processus
- Signalement des ports risqués exposés (SMB, Redis, MongoDB, RDP, Telnet…)
- Suggestions de correctifs pour chaque problème

## Installation

```bash
git clone https://github.com/thedevnoxa/fw-analyzer
cd fw-analyzer
# Aucune dépendance externe
```

## Utilisation

```bash
sudo python3 fw_analyzer.py
sudo python3 fw_analyzer.py --info   # affiche aussi les résultats OK
```

## Exemple de sortie

```
=======================================================================
  FIREWALL ANALYSIS REPORT
=======================================================================
  [CRITICAL] Open Ports      TCP/6379 (redis) — Redis — no auth by default
              Fix: Review if TCP/6379 needs to be publicly accessible
  [HIGH    ] Open Ports      TCP/3306 (mysqld) — MySQL exposed to network
  [MEDIUM  ] iptables        INPUT chain default policy is ACCEPT
              Fix: iptables -P INPUT DROP
  [LOW     ] iptables        Loopback (lo) rule not found
              Fix: iptables -A INPUT -i lo -j ACCEPT

  Summary: CRITICAL: 1  HIGH: 1  MEDIUM: 1  LOW: 1
=======================================================================
```

## Stack

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)

---
*Projet réalisé par [Noxa](https://github.com/thedevnoxa) — Bac Pro CIEL*

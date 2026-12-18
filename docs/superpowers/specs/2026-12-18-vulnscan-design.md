# vulnscan — conception

Date : 2026-12-18 · Statut : approuvé

## Intention

Un analyseur de vulnérabilités réseau en Python, en ligne de commande, publié en dépôt public sur le compte GitHub
**X0vaH**. C'est un projet de portfolio : il doit montrer à la fois du code propre, une compréhension du réseau et de
la sécurité. Il scanne un réseau qu'on a le droit de scanner, repère les machines, leurs ports et services ouverts,
signale les configurations à risque et produit un rapport HTML lisible.

## Objectifs

- **A. Découverte** : machines actives, ports TCP ouverts, service et version de chacun.
- **B. Alertes de configuration** : règles qui signalent les services à risque (Telnet, FTP en clair, SMB/RDP exposés,
  bases de données ouvertes, etc.), chacune avec une gravité (faible, moyenne, élevée) et une recommandation.
- **C. Failles connues (CVE), sur demande seulement** (`--cve`) : interrogation de l'API publique NVD 2.0 pour les
  versions détectées. Sans `--cve`, aucune connexion à internet.
- **Rapport** : un fichier HTML autonome (CSS intégré, aucun appel externe), plus un JSON des mêmes résultats.
- **Deux moteurs** : moteur Python maison par défaut ; `--moteur nmap` utilise Nmap s'il est installé.

## Non-objectifs

- Pas d'exploitation, pas de force brute de mots de passe, pas d'évasion de détection (pas de scan furtif, de
  fragmentation, de leurre).
- Pas d'UDP dans la première version (lent et peu fiable sans privilèges).
- Pas d'interface graphique ni de serveur web ; le rapport est un fichier.

## Anti-objectifs (échec même si ça « marche »)

- Un outil qui scanne Internet par défaut ou sans garde-fou.
- Des alertes inventées : une CVE n'est affichée que si NVD la relie à la version détectée ; une version inconnue
  donne « version indisponible », jamais une supposition.
- Un rapport HTML qui exécute du contenu venu du réseau (bannières non échappées = XSS dans son propre rapport).

## Contraintes

- Python 3.11+, fonctionne sous Windows, macOS et Linux **sans droits administrateur** (scan TCP connect, pas de
  paquets bruts).
- Dépendances minimales : `jinja2` (gabarit HTML avec échappement automatique). Nmap et la clé NVD sont optionnels.
- **Garde-fous légaux** : par défaut, seules les plages privées (RFC 1918, loopback, link-local) sont acceptées ;
  une cible publique exige `--autorise`. Plage limitée à /16 au plus. Le README rappelle qu'il faut
  l'autorisation du propriétaire du réseau.
- Aucune clé dans le dépôt : `NVD_API_KEY` lue dans l'environnement, facultative (sans clé, NVD limite le débit ;
  l'outil attend en conséquence).
- Exemples et tests avec des adresses de documentation (`192.0.2.0/24`) ou `127.0.0.1`, jamais un vrai réseau.

## Approches considérées

1. **Moteur Python seul** — aucune installation, montre le plus de savoir-faire ; détection de version moins fine.
2. **Nmap seul** — détection excellente, mais dépendance externe et projet « enveloppe ».
3. **Les deux** *(choisi par le propriétaire)* — Python par défaut, `--moteur nmap` en option. Les deux moteurs
   produisent le même modèle de résultats, donc les règles, les CVE et le rapport ne savent pas quel moteur a tourné.

## Architecture (choix du constructeur, à corriger au besoin)

```
src/vulnscan/
  cli.py          argparse : cible, -p/--ports, --moteur, --cve, -o/--sortie, --delai, --simultanes, --autorise
  targets.py      analyse CIDR/plage/hôte, garde-fous (privé vs public, taille max)
  models.py       dataclasses : Host, Port, Service, Finding, ScanResult
  engines/
    native.py     asyncio : découverte (connexion TCP sur ports courants), scan de ports, lecture de bannières
    nmap.py       lance `nmap -sV -oX -`, lit le XML, remplit les mêmes modèles
  fingerprint.py  reconnaissance service/version à partir des bannières (SSH, HTTP Server, FTP, SMTP…)
  rules.py        règles de configuration à risque → Finding (gravité, recommandation)
  cve.py          client NVD 2.0 (CPE ou mot-clé), cache local, respect du débit
  report/
    html.py + template.html.j2   rapport autonome
    json.py
tests/            pytest ; serveurs factices sur 127.0.0.1, XML Nmap d'exemple, réponses NVD enregistrées
```

- Ports par défaut : une centaine de ports TCP courants ; `-p 1-1024` ou `-p 22,80,443` pour changer.
- Rapport : résumé en tête (machines, ports, alertes par gravité), puis une section par machine (tableau des ports,
  alertes, CVE avec score CVSS et lien NVD).
- Outillage : `ruff` (lint et format), `pytest`, GitHub Actions sur Windows et Linux, `pyproject.toml`, licence MIT.
- Langue : tout en français (README, rapport, options, messages, commentaires, documentation) ; seuls les messages de commit et les identifiants du code sont en anglais.

## Laissé au constructeur

Liste exacte des ports par défaut et des règles, concurrence par défaut, présentation visuelle du rapport,
format du cache NVD.

# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

# vulnscan

Analyseur de vulnérabilités réseau en Python, en ligne de commande : découverte des machines, ports TCP et services,
alertes de configuration, failles connues (CVE) sur demande, rapport HTML et JSON. Projet de portfolio public sur
GitHub (**X0vaH**). Conception : [docs/superpowers/specs/2026-12-18-vulnscan-design.md](docs/superpowers/specs/2026-12-18-vulnscan-design.md).

## Commandes

```powershell
python -m venv .venv; .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff check .; ruff format --check .
pytest                                   # tous les tests
pytest tests/test_targets.py::test_name  # un seul test
vulnscan 127.0.0.1 -p 1-1024            # essai local → rapports/rapport-<date>_<heure>.html
```

## Architecture

- Deux moteurs (`engines/native.py` en asyncio, `engines/nmap.py` qui lit le XML de `nmap -sV -oX -`) remplissent
  **le même modèle** (`models.py`). Tout ce qui suit (`fingerprint`, `rules`, `cve`, `report/`) ne dépend que du modèle,
  jamais du moteur : un changement de moteur ne doit rien toucher en aval.
- `targets.py` porte les garde-fous : liste blanche explicite de réseaux locaux (`PRIVATE_NETWORKS`, pas
  `ipaddress.is_private`, trop large), IPv4 déguisée en IPv6 convertie, sauf `--autorise` ; /16 au plus. Ne jamais
  les affaiblir ni les contourner.
- `cve.py` est le seul code qui sort sur internet, et seulement avec `--cve`. Requête par produit
  (`virtualMatchString=cpe:2.3:a:<vendeur>:<produit>`, paginée, cache 24 h), filtrage local par `_affects`
  (vendeur et produit vérifiés ; en CPE, `*` = toute valeur, `-` = aucune). Un produit absent de `PRODUCTS` ou une
  version non comparable : aucune CVE affirmée, un avertissement. Clé facultative `NVD_API_KEY` ; respecter le débit.
- `cli.py` : une erreur pendant `--cve` ne doit jamais empêcher l'écriture du rapport.
- `report/` : gabarit Jinja2 avec échappement automatique ; tout texte venu du réseau (bannières, en-têtes) est non
  fiable. Le HTML est autonome (CSS intégré, aucun appel externe).

## Règles

- **Tout en français** : README, rapport, options et messages de la CLI, commentaires, documentation.
  Seuls les **messages de commit** (en anglais, `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`) et les
  identifiants du code sont en anglais.
- Ne jamais inventer une version ou une CVE : donnée inconnue = « indisponible » ; une CVE n'est montrée que si NVD
  la relie à la version détectée.
- Hors périmètre : exploitation, force brute, scan furtif ou évasion de détection, UDP (première version).
- Tests sans réseau réel : serveurs factices sur `127.0.0.1`, XML Nmap et réponses NVD enregistrés ; exemples avec
  `192.0.2.0/24` (adresses de documentation).
- Une seule dépendance d'exécution (`jinja2`) ; en ajouter une seulement si on le demande.
- Compte GitHub **X0vaH** seulement. Aucune clé, aucun résultat de scan réel dans le dépôt (`rapport*`, `*.json` de
  sortie ignorés par git).

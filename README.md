# vulnscan

Analyseur de vulnérabilités réseau en Python. Il scanne un réseau, repère les machines, leurs ports TCP ouverts et
les services qui tournent dessus, signale les configurations à risque, cherche au besoin les failles connues (CVE)
et produit un rapport HTML lisible.

> **Avertissement.** Scanner un réseau sans l'autorisation de son propriétaire peut être illégal (au Canada,
> l'article 342.1 du Code criminel vise l'utilisation non autorisée d'un ordinateur). N'utilisez vulnscan que sur
> vos propres réseaux ou dans un cadre autorisé (laboratoire, mandat de test d'intrusion). Par défaut, l'outil
> n'accepte que les réseaux locaux (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, ::1, fe80::/10, fc00::/7).

## Ce qu'il fait

- **Découverte** : machines qui répondent, ports TCP ouverts, service et version (lecture des bannières).
- **Alertes de configuration** : Telnet, FTP en clair, SMB, RDP, VNC, bases de données exposées, site sans HTTPS…
  chacune avec une gravité (faible, moyenne, élevée) et un conseil de correction.
- **Failles connues, sur demande** (`--cve`) : recherche dans la base publique [NVD](https://nvd.nist.gov/). Une CVE
  n'est affichée que si NVD la relie à la version détectée. Sans `--cve`, rien ne sort sur internet.
- **Deux moteurs** : un moteur Python maison (asyncio, sans droits administrateur) ou
  [Nmap](https://nmap.org/) s'il est installé (`--moteur nmap`). Les deux donnent le même rapport.
- **Rapports** : un fichier HTML autonome (aucune ressource externe, thème clair ou sombre) et un JSON.

## Installation

Python 3.11 ou plus récent.

```powershell
git clone https://github.com/X0vaH/vulnscan.git
cd vulnscan
python -m venv .venv
.venv\Scripts\Activate.ps1      # Linux et macOS : source .venv/bin/activate
pip install .
```

### Installer Nmap (facultatif)

Nmap n'est nécessaire que pour `--moteur nmap` ; le moteur Python par défaut fonctionne sans lui.

| Système | Installation |
|---|---|
| Windows | Télécharger l'installateur `nmap-<version>-setup.exe` sur [nmap.org/download](https://nmap.org/download) et le lancer (il ajoute Nmap au `PATH`). Autre choix : `winget install Insecure.Nmap`, mais winget fournit une version plus ancienne. |
| macOS | `brew install nmap` ([Homebrew](https://brew.sh)) ou l'installateur `.dmg` de [nmap.org/download](https://nmap.org/download) |
| Debian, Ubuntu | `sudo apt install nmap` |
| Fedora | `sudo dnf install nmap` |
| Arch | `sudo pacman -S nmap` |

Rouvrez ensuite le terminal, puis vérifiez :

```powershell
nmap --version
```

Si la commande est introuvable, Nmap n'est pas dans le `PATH` : vulnscan affichera « Nmap est introuvable ».
vulnscan lance Nmap en scan TCP connect (`-sT`), qui ne demande pas de droits administrateur.

## Utilisation

```powershell
vulnscan 192.168.1.0/24                     # ~100 ports courants sur tout le réseau local
vulnscan 192.168.1.10 -p 1-1024             # une machine, ports 1 à 1024
vulnscan 192.168.1.10 -p 22,80,443 --cve    # avec recherche des failles connues
vulnscan 192.168.1.0/24 --moteur nmap       # avec Nmap
```

Les rapports sont rangés dans le dossier `rapports/` (créé au besoin, là où la commande est lancée), avec la date
et l'heure du scan dans le nom : `rapports/rapport-2026-12-18_14-51-30.html` et `.json`. Le chemin complet est
affiché à la fin du scan. Avec `-o`, vous choisissez vous-même le nom et l'emplacement.

| Option | Rôle |
|---|---|
| `cible` | adresse, plage CIDR (au plus /16) ou nom d'hôte |
| `-p`, `--ports` | ports à tester : `22,80,1-1024` (défaut : une centaine de ports courants) |
| `--moteur python\|nmap` | moteur de scan (défaut : `python`) |
| `--cve` | chercher les failles connues dans NVD (connexion internet) |
| `-o`, `--sortie` | nom des rapports, sans extension (défaut : `rapports/rapport-<date>_<heure>`) |
| `--delai` | délai d'attente par connexion, en secondes (défaut : 1) |
| `--simultanes` | nombre de connexions simultanées (défaut : 200) |
| `--autorise` | confirme que vous avez le droit de scanner une cible publique |

**Clé NVD (facultative).** Sans clé, NVD limite à 5 requêtes par 30 secondes et vulnscan attend en conséquence.
Avec une [clé gratuite](https://nvd.nist.gov/developers/request-an-api-key), mettez-la dans la variable
d'environnement `NVD_API_KEY` ; ne l'écrivez jamais dans un fichier du dépôt. Les réponses sont gardées en cache
(`%LOCALAPPDATA%\vulnscan\nvd` ou `~/.cache/vulnscan/nvd`).

## Fonctionnement

```
cible ──► targets (garde-fous) ──► moteur python | nmap ──► modèle commun (Host, Port, Service)
                                                              │
                         rules (alertes) ◄────────────────────┤
                         cve (NVD, avec --cve) ◄──────────────┤
                                                              ▼
                                                   rapport HTML + JSON
```

- Le moteur Python ouvre des connexions TCP complètes (*connect scan*) avec un nombre fixe de travailleurs asyncio :
  la mémoire reste constante même sur un /16. Il lit ce que le service envoie (SSH, FTP, SMTP, MySQL…) ou envoie une
  requête `HEAD` minimale sur les ports web.
- Les bannières viennent du réseau, donc elles ne sont pas fiables : le rapport les échappe (Jinja2) et masque les
  caractères de contrôle.
- Une version qu'on n'a pas pu identifier est affichée « indisponible », jamais devinée.
- Avec `--cve`, vulnscan demande à NVD toutes les CVE du produit (vendeur et produit CPE, par exemple
  `openbsd:openssh`), puis garde celles dont une configuration couvre la version détectée. Résultats en cache 24 h.

## Limites

- TCP seulement (pas d'UDP), pas de scan furtif ni d'évasion de détection, pas d'exploitation : vulnscan observe,
  il n'attaque pas.
- La détection de version du moteur Python est plus simple que celle de Nmap.
- Les descriptions des CVE sont en anglais (texte d'origine de NVD).
- Les CVE sont cherchées seulement pour les produits connus de la table `PRODUCTS` (`cve.py`) et une version
  comparable ; sinon le rapport l'indique. Une distribution Linux peut avoir corrigé une faille sans changer le
  numéro de version (correctifs rétroportés) : une CVE listée est une piste à vérifier, pas une preuve.

## Développement

```powershell
pip install -e ".[dev]"
ruff check . ; ruff format --check .
pytest
```

Les tests n'utilisent aucun réseau réel : serveurs factices sur `127.0.0.1`, sortie Nmap et réponses NVD
enregistrées (fictives, identifiants `CVE-0000-*`).

## Licence

[MIT](LICENSE)

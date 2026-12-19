# Scanner réseau en C

Outil en ligne de commande pour **découvrir les hôtes actifs** et **vérifier les ports ouverts** sur un réseau **explicitement autorisé**.

> **Statut :** MVP fonctionnel (découverte d'hôtes + scan TCP).

## Objectif

Ce projet vise à fournir un scanner réseau simple, écrit en C, permettant de :

- découvrir les machines accessibles sur un réseau local ou une plage d'adresses IP ;
- vérifier l'état de ports TCP (ouverts/fermés/filtrés, selon la méthode utilisée) ;
- afficher des résultats lisibles pour faciliter l'audit et le diagnostic réseau.

## Avertissement légal

**À utiliser uniquement sur des réseaux et systèmes pour lesquels vous disposez d'une autorisation explicite.**

Le scan de réseau sans autorisation peut être illégal et/ou contraire aux politiques de sécurité de votre organisation. L'auteur et les contributeurs ne sauraient être tenus responsables d'un usage abusif de cet outil.

## Fonctionnalités

- **Découverte d'hôtes**
  - balayage d'une adresse IP unique, d'une plage (`192.168.1.1-192.168.1.50`) ou d'un CIDR (`192.168.1.0/24`) ;
  - détection de disponibilité par sondes TCP sur des ports courants (80, 443, 22, 445, 135, 139, 8080), sans ICMP brut.
- **Scan de ports**
  - scan TCP connect sur une liste de ports ou une plage (`1-1024`) ;
  - identification des ports ouverts/fermés/filtrés ;
  - délai d'attente (timeout) configurable.
- **Sortie**
  - affichage clair dans le terminal ;
  - enregistrement du rapport dans un fichier (`--output`, fichier écrasé) ;
  - format texte (par défaut) ou CSV (`--format csv`).
- **Sécurité d'utilisation**
  - messages explicites sur le périmètre autorisé ;
  - options limitant le volume de scan (timeout, limite d'expansion des cibles).

## Prérequis

- Système : Linux (cible principale)
- Compilateur : `gcc` (ou compatible C11)
- Outils de build : `make` (recommandé)
- Bibliothèques : bibliothèque standard C + API sockets POSIX
- Droits : certains modes de scan (ex. ICMP brut) peuvent nécessiter des privilèges élevés (`sudo`/capacités)

## Structure du projet

```text
.
├── README.md
├── LICENSE
├── Makefile
├── include/
│   ├── discover.h       # Découverte d'hôtes
│   ├── portscan.h       # Scan de ports
│   └── utils.h          # Fonctions utilitaires (parsing, affichage, temps)
└── src/
    ├── main.c           # Point d'entrée / CLI
    ├── discover.c       # Logique de découverte d'hôtes
    ├── portscan.c       # Logique de scan de ports
    └── utils.c          # Utilitaires partagés
```

## Compilation

```bash
make
```

Ou manuellement :

```bash
gcc -Wall -Wextra -Wpedantic -std=c11 -D_DEFAULT_SOURCE -Iinclude src/*.c -o scanner_reseau
```

## Utilisation

```bash
./scanner_reseau --target 192.168.1.0/24 --ports 22,80,443
```

Exemples :

```bash
# Découverte d'hôtes sur un sous-réseau
./scanner_reseau --discover 192.168.1.0/24

# Scan de ports sur une machine
./scanner_reseau --target 192.168.1.10 --ports 1-1024

# Scan avec timeout personnalisé (ms) et mode verbeux
./scanner_reseau --target 192.168.1.10 --ports 80,443 --timeout 500 --verbose

# Enregistrer le rapport dans un fichier
./scanner_reseau --target 192.168.1.10 --ports 1-1024 --output rapport.txt

# Export CSV
./scanner_reseau --target 192.168.1.10 --ports 22,80,443 --format csv --output resultat.csv
```

### Options CLI

| Option | Description |
|---|---|
| `--target <ip|cidr|plage>` | Cible à scanner (scan de ports) |
| `--discover <ip|cidr|plage>` | Découverte des hôtes actifs |
| `--ports <liste|plage>` | Ports à tester (ex. `22,80,443` ou `1-1024`) |
| `--timeout <ms>` | Délai d'attente par tentative (défaut : 500) |
| `--output <fichier>` | Enregistre le rapport dans un fichier (écrasé) |
| `--format <text\|csv>` | Format de sortie (défaut : `text`) |
| `--verbose`, `-v` | Affiche la progression et les détails |
| `--help` | Affiche l'aide |

## Fonctionnement

L'implémentation s'appuie sur les sockets réseau POSIX en C (IPv4) :

1. **Analyse des arguments** : validation de la cible et des ports.
2. **Découverte des hôtes** : tentatives de connexion TCP sur des ports courants pour identifier les machines joignables (un hôte répondant en `open` ou `closed` est considéré actif).
3. **Scan des ports** : tentative de connexion TCP non bloquante (`connect` + `select`) sur les ports demandés, avec timeout.
4. **Rapport** : affichage de l'état des hôtes/ports et de la durée totale.

## Limites connues

- Les pare-feu peuvent masquer des hôtes ou faire apparaître des ports comme filtrés.
- La découverte repose sur des sondes TCP (pas ICMP) : un hôte filtrant tous les ports sondés peut apparaître comme inactif.
- Les scans sont séquentiels et peuvent être lents sur de grandes plages.
- L'outil cible IPv4 uniquement (pas de DNS/IPv6).
- Certains résultats dépendent des privilèges système et de la configuration réseau.

## Feuille de route

- [x] Initialiser la structure du projet (`src/`, `include/`, `Makefile`)
- [x] Implémenter le parsing des arguments CLI
- [x] Implémenter la découverte d'hôtes
- [x] Implémenter le scan TCP de ports
- [x] Ajouter la gestion du timeout et des erreurs
- [ ] Ajouter des tests basiques et des exemples
- [x] (Optionnel) Ajouter un mode de sortie CSV (JSON restant)

## Licence

Ce projet est distribué sous licence **GNU GPL v3.0**. Voir le fichier [`LICENSE`](LICENSE).

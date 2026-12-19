# Scanner réseau en C

Outil en ligne de commande pour **découvrir les hôtes actifs** et **vérifier les ports ouverts** sur un réseau **explicitement autorisé**.

> **Statut :** MVP en cours de développement (découverte d'hôtes + scan TCP fonctionnels).

## Objectif

Ce projet vise à fournir un scanner réseau simple, écrit en C, permettant de :

- découvrir les machines accessibles sur un réseau local ou une plage d'adresses IP ;
- vérifier l'état de ports TCP (ouverts/fermés/filtrés, selon la méthode utilisée) ;
- afficher des résultats lisibles pour faciliter l'audit et le diagnostic réseau.

## Avertissement légal

**À utiliser uniquement sur des réseaux et systèmes pour lesquels vous disposez d'une autorisation explicite.**

Le scan de réseau sans autorisation peut être illégal et/ou contraire aux politiques de sécurité de votre organisation. L'auteur et les contributeurs ne sauraient être tenus responsables d'un usage abusif de cet outil.

## Fonctionnalités prévues

- **Découverte d'hôtes**
  - balayage d'une adresse IP unique, d'une plage (`192.168.1.1-192.168.1.50`) ou d'un CIDR (`192.168.1.0/24`) ;
  - détection basique de disponibilité (ex. ping/ICMP ou tentative de connexion selon l'implémentation).
- **Scan de ports**
  - scan TCP sur une liste de ports ou une plage (`1-1024`) ;
  - identification des ports ouverts ;
  - délai d'attente (timeout) configurable.
- **Sortie**
  - affichage clair dans le terminal ;
  - (optionnel) export des résultats dans un fichier texte/CSV.
- **Sécurité d'utilisation**
  - messages explicites sur le périmètre autorisé ;
  - options limitant le volume de scan (timeout, nombre de cibles/ports).

## Prérequis

- Système : Linux (cible principale)
- Compilateur : `gcc` (ou compatible C11)
- Outils de build : `make` (recommandé)
- Bibliothèques : bibliothèque standard C + API sockets POSIX
- Droits : certains modes de scan (ex. ICMP brut) peuvent nécessiter des privilèges élevés (`sudo`/capacités)

## Structure du projet (prévue)

```text
.
├── README.md
├── Makefile
├── include/
│   ├── scanner.h        # Types et interfaces principales
│   ├── discover.h       # Découverte d'hôtes
│   ├── portscan.h       # Scan de ports
│   └── utils.h          # Fonctions utilitaires (parsing, affichage, temps)
└── src/
    ├── main.c           # Point d'entrée / CLI
    ├── discover.c       # Logique de découverte d'hôtes
    ├── portscan.c       # Logique de scan de ports
    └── utils.c          # Utilitaires partagés
```

> La structure pourra évoluer pendant le développement.

## Compilation (prévue)

```bash
make
```

Ou manuellement :

```bash
gcc -Wall -Wextra -Wpedantic -std=c11 -Iinclude src/*.c -o scanner_reseau
```

## Utilisation (prévue)

```bash
./scanner_reseau --target 192.168.1.0/24 --ports 22,80,443
```

Exemples envisagés :

```bash
# Découverte d'hôtes sur un sous-réseau
./scanner_reseau --discover 192.168.1.0/24

# Scan de ports sur une machine
./scanner_reseau --target 192.168.1.10 --ports 1-1024

# Scan avec timeout personnalisé (ms)
./scanner_reseau --target 192.168.1.10 --ports 80,443 --timeout 500
```

### Options CLI envisagées

| Option | Description |
|---|---|
| `--target <ip|cidr|plage>` | Cible à scanner |
| `--discover <ip|cidr|plage>` | Découverte des hôtes actifs |
| `--ports <liste|plage>` | Ports à tester (ex. `22,80,443` ou `1-1024`) |
| `--timeout <ms>` | Délai d'attente par tentative |
| `--output <fichier>` | Sauvegarde des résultats |
| `--help` | Affiche l'aide |

## Fonctionnement (aperçu)

L'implémentation prévue s'appuiera sur les sockets réseau POSIX en C :

1. **Analyse des arguments** : validation de la cible et des ports.
2. **Découverte des hôtes** : envoi de requêtes (selon la méthode retenue) pour identifier les machines joignables.
3. **Scan des ports** : tentative de connexion TCP (`connect`) sur les ports demandés.
4. **Rapport** : affichage de l'état des hôtes/ports et du temps de réponse.

## Limites connues (à anticiper)

- Les pare-feu peuvent masquer des hôtes ou faire apparaître des ports comme filtrés.
- Les scans peuvent être lents sans parallélisation.
- Certains résultats dépendent des privilèges système et de la configuration réseau.
- Le comportement peut varier selon les systèmes et les équipements réseau.

## Feuille de route

- [ ] Initialiser la structure du projet (`src/`, `include/`, `Makefile`)
- [ ] Implémenter le parsing des arguments CLI
- [ ] Implémenter la découverte d'hôtes
- [ ] Implémenter le scan TCP de ports
- [ ] Ajouter la gestion du timeout et des erreurs
- [ ] Ajouter des tests basiques et des exemples
- [ ] (Optionnel) Ajouter un mode de sortie CSV/JSON

## Licence

À définir.

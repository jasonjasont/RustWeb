# RustWeb - Analyseur Web Complet

Un outil d'analyse technique complet développé en Rust pour inspecter les sites web, leurs certificats SSL et leur infrastructure réseau.

## Description

RustWeb effectue une analyse approfondie des sites web en collectant des informations techniques sur la connexion, la sécurité, le contenu et le routage réseau. L'outil analyse par défaut https://taisen.fr mais peut être utilisé avec n'importe quelle URL.

## Fonctionnalités

### Analyse de la requête HTTP
- Exécution d'une requête GET vers le site web cible
- Affichage du statut de réponse et de la taille du contenu

### Informations réseau et DNS
- Résolution DNS avec identification du serveur utilisé
- Affichage des adresses IP source et destination
- Affichage des ports source et destination utilisés

### Analyse de sécurité
- Extraction des headers HTTP liés à la sécurité
- Analyse des headers de sécurité intégrés dans le HTML
- Identification du Content-Type avec explication de son utilité

### Analyse du contenu web
- Extraction et stockage de toutes les balises HTML
- Affichage spécifique du titre principal (balise H1)
- Statistiques sur les types de balises utilisées

### Analyse des certificats SSL/TLS
- Extraction de la clé publique du certificat
- Identification de l'autorité de certification
- Analyse du format et de la taille du certificat

### Traceroute réseau
- Affichage de la liste des équipements réseau traversés
- Cartographie du chemin réseau vers le site web

## Installation

### Prérequis
- Rust (version stable)
- Cargo (inclus avec Rust)
- Accès réseau pour les requêtes sortantes
- Commande `traceroute` installée sur le système

### Compilation
```bash
git clone <repository-url>
cd RustWeb
cargo build --release
```

## Utilisation

### Analyse du site par défaut (taisen.fr)
```bash
cargo run
```

### Analyse d'un site personnalisé
```bash
cargo run -- https://example.com
cargo run -- http://monsite.fr
```

## Dépendances

- `tokio` - Runtime asynchrone
- `reqwest` - Client HTTP
- `trust-dns-resolver` - Résolution DNS
- `native-tls` - Support TLS/SSL
- `base64` - Encodage Base64
- `anyhow` - Gestion d'erreurs

## Structure du projet

```
RustWeb/
├── Cargo.toml          # Configuration et dépendances
├── src/
│   └── main.rs         # Code source principal
└── README.md           # Documentation
```

## Exemple de sortie

```
Analyse de https://taisen.fr
═══════════════════════════════════════════

Execution de la requete GET...
Requete GET effectuee avec succes

Resolution DNS...
Informations DNS pour 'taisen.fr':
   IP resolue par le serveur DNS: 185.199.111.153
   Serveur DNS qui a resolu le domaine: 8.8.8.8 (dns.google)

Informations de connexion source...
   IP source: 192.168.1.100
   Port source: 54321
   IP de destination utilisee: 185.199.111.153
   Port de destination: 443

Headers de securite...
   ACCESS-CONTROL-ALLOW-ORIGIN: *

Content-Type...
   Content-Type: text/html; charset=utf-8
   Type: Document HTML
   Utilite: Page web avec contenu HTML structure

Balises H1 trouvees:
   H1 #1: "Une réponse sur mesure à vos besoins en cybersécurité"

Informations du certificat SSL...
   Clé publique: Format X.509 DER, Taille: 1267 octets
   Autorité de certification: Let's Encrypt Authority

Traceroute vers le site web...
   Total d'equipements traverses: 5
```

## Développement

### Structure du code
Le projet est organisé en fonctions modulaires :
- `perform_get_request()` - Gestion des requêtes HTTP
- `resolve_dns()` - Résolution DNS
- `display_security_headers()` - Analyse des headers de sécurité
- `extract_and_display_html_tags()` - Parsing HTML
- `display_certificate_info()` - Analyse des certificats
- `display_traceroute()` - Traceroute réseau

### Ajout de fonctionnalités
Pour ajouter de nouvelles analyses :
1. Créer une nouvelle fonction async dans `main.rs`
2. L'appeler dans la fonction `main()`
3. Suivre le pattern d'affichage existant


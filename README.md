# AES contre RSA : comparaison des performances

[![tests](https://github.com/karl-zimmer/tipe-comparaison-aes-rsa/actions/workflows/tests.yml/badge.svg)](https://github.com/karl-zimmer/tipe-comparaison-aes-rsa/actions/workflows/tests.yml)

Deux programmes en C chiffrent puis déchiffrent un message de même taille avec OpenSSL, l'un avec AES-128 (symétrique), l'autre avec RSA-2048 (asymétrique), et mesurent le temps de chaque opération.

**À taille égale, RSA est environ 100 fois plus lent qu'AES pour chiffrer, et plusieurs milliers de fois plus lent pour déchiffrer.**

Projet de recherche réalisé en classe préparatoire (TIPE, 2024-2025).

## Résultats

| Opération | AES (ms) | RSA (ms) | Ratio |
|---|---:|---:|---:|
| Chiffrer 50 000 caractères | 0,101 | 9,60 | 95 |
| Déchiffrer 50 000 caractères | 0,034 | 258 | 7 600 |
| Chiffrer 500 000 caractères | 0,787 | 90,6 | 115 |
| Déchiffrer 500 000 caractères | 0,182 | 2 546 | 14 000 |

Médiane de 5 exécutions (AMD Ryzen 5 7530U, Windows 11, OpenSSL 4.1.0), sans compter la génération de la clé RSA.

RSA permet de transmettre une clé sans secret partagé au départ, mais il est trop lent pour chiffrer de gros volumes. D'où le chiffrement hybride : RSA protège la clé, AES chiffre les données. Cette approche n'est pas implémentée ici.

## Tester

Sous Debian ou Ubuntu (sous Windows, passer par WSL) :

```bash
sudo apt install git build-essential libssl-dev
git clone https://github.com/karl-zimmer/tipe-comparaison-aes-rsa.git
cd tipe-comparaison-aes-rsa
make
./aes_bench
./rsa_bench
```

- `./aes_bench 500000` change la taille du message (50 000 caractères par défaut).
- `make test` vérifie que le texte déchiffré est identique à l'original, pour 8 tailles de message.

## Méthode

- **AES** ([`aes_bench.c`](aes_bench.c)) : mode CBC, clé et vecteur d'initialisation aléatoires à chaque exécution.
- **RSA** ([`rsa_bench.c`](rsa_bench.c)) : padding OAEP, message découpé en blocs de 214 octets, le maximum pour une clé de 2048 bits.
- **Temps** : temps réel mesuré avec `clock_gettime(CLOCK_MONOTONIC)`.
- **Processeur et consommation** : relevés pendant le TIPE en dehors du code, avec HWMonitor et une mesure de courant à la prise.

## Limites

- Les temps dépendent de la machine, notamment des instructions processeur dédiées à AES.
- Chaque exécution fait une seule mesure : il faut répéter pour obtenir une médiane.
- AES-CBC ne protège pas l'intégrité des données. Pour un usage réel, il faut un mode authentifié comme AES-GCM.

# AES contre RSA : comparaison des performances

[![tests](https://github.com/karl-zimmer/tipe-comparaison-aes-rsa/actions/workflows/tests.yml/badge.svg)](https://github.com/karl-zimmer/tipe-comparaison-aes-rsa/actions/workflows/tests.yml)

Deux programmes en C, écrits avec OpenSSL, chiffrent puis déchiffrent un message de même taille : l'un avec AES-128 (symétrique), l'autre avec RSA-2048 (asymétrique). Chacun mesure le temps de chaque opération.

TIPE réalisé en CPGE MPI (2024-2025).

## Résultats

| Taille du message | Opération | AES-128-CBC | RSA-2048-OAEP | Rapport RSA / AES |
|---|---|---:|---:|---:|
| 50 000 caractères | Chiffrement | 0,101 ms | 9,60 ms | 95 |
| 50 000 caractères | Déchiffrement | 0,034 ms | 258 ms | 7 600 |
| 500 000 caractères | Chiffrement | 0,787 ms | 90,6 ms | 115 |
| 500 000 caractères | Déchiffrement | 0,182 ms | 2 546 ms | 14 000 |

Médiane de 5 exécutions sur un PC portable (AMD Ryzen 5 7530U, Windows 11, OpenSSL 4.1.0). S'y ajoute pour RSA la génération de la clé, très variable : de 36 à 116 ms.

RSA est beaucoup trop lent pour chiffrer de gros volumes, mais il permet de transmettre une clé sans secret partagé au départ. Le chiffrement hybride combine les deux : RSA protège la clé, AES chiffre les données. Cette approche n'est pas implémentée ici.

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

Le message fait 50 000 caractères par défaut. Pour une autre taille : `./aes_bench 500000`.

`make test` vérifie que le texte déchiffré est identique à l'original pour 8 tailles, dont celles qui entourent les limites de bloc (16 octets pour AES, 214 pour RSA).

## Contenu

| Fichier | Rôle |
|---|---|
| [`aes_bench.c`](aes_bench.c) | Chiffrement et déchiffrement AES-128 en mode CBC |
| [`rsa_bench.c`](rsa_bench.c) | Génération de clé RSA-2048, chiffrement et déchiffrement OAEP par blocs |
| [`Makefile`](Makefile) | Compilation et tests |

## Méthode

- **Message** : caractères aléatoires tirés avec `RAND_bytes`.
- **AES** : clé et vecteur d'initialisation aléatoires à chaque exécution.
- **RSA** : message découpé en blocs de 214 octets, le maximum en OAEP avec une clé de 2048 bits, soit 234 blocs pour 50 000 caractères.
- **Temps** : temps réel mesuré avec `clock_gettime(CLOCK_MONOTONIC)`.
- **Processeur et consommation** : relevés pendant le TIPE en dehors du code, avec HWMonitor et une mesure de courant à la prise.

## Limites

- Les temps dépendent de la machine, notamment des instructions processeur dédiées à AES.
- Chaque exécution fait une seule mesure : il faut répéter pour obtenir une médiane.
- La mesure à la prise inclut toute la machine, pas seulement le processeur.
- AES-CBC ne protège pas l'intégrité des données. Pour un usage réel, il faut un mode authentifié comme AES-GCM.

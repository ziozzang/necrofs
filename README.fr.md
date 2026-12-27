# necrofs

[English](README.md) · [한국어](README.ko.md) · [简体中文](README.zh.md) · [日本語](README.ja.md) · **Français** · [Deutsch](README.de.md) · [Português](README.pt.md) · [Español](README.es.md)

Outil multiplateforme, sans montage, de récupération de disque, d'analyse forensique, de diagnostic S.M.A.R.T., d'imagerie et de clonage intelligents, de comparaison de deux images, d'extraction d'artefacts OS, de sculpture universelle d'espace non alloué, de règles YARA-lite, de rapports HTML/Markdown hors ligne, de déverrouillage de volumes chiffrés (avec clés fournies par l'utilisateur), de contrôle d'intégrité, de formatage de partitions en Rust pur et de serveur HTTP de preuves en lecture seule — livré sous forme de binaire statique unique, de bibliothèque Rust intégrable **et** de liaisons C/Python. necrofs lit directement et **en lecture seule par défaut** les disques physiques, les fichiers bruts `.img`, les conteneurs de disques virtuels (`.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`), les images forensiques (`.E01`, `.aff4`) et les URL HTTP/HTTPS à plages d'octets distantes — sans aucun montage noyau sous Linux, macOS et Windows.

![Fichiers supprimés à gauche, dossier de récupération à droite](docs/images/files.png)

> **Tout d'abord : arrêtez d'utiliser le disque.** Chaque écriture peut écraser définitivement des données supprimées. Démontez le lecteur et enregistrez les fichiers récupérés sur un autre disque.

## Victime d'un rançongiciel ou d'une panne de disque ?

Débranchez le lecteur, ne le démarrez **pas** et ne le montez **pas**, puis examinez-le strictement en lecture seule depuis une autre machine.

- **Récupérer les originaux supprimés avant qu'ils ne disparaissent** : de nombreux rançongiciels écrivent des copies chiffrées dans de nouveaux fichiers et suppriment les originaux, ou laissent intactes des instantanés et des traces de journal antérieures à l'incident. Lire les octets bruts sans montage permet à necrofs de récupérer les originaux supprimés depuis les **journaux JBD2 Ext3/Ext4**, les **instantanés et points de contrôle APFS**, les **journaux circulaires HFS+**, **`$MFT` / `$UsnJrnl` NTFS** et les **entrées de dossier FAT/exFAT** — avant que le démarrage ou le montage ne rejoue le journal.
- **Sauvetage multi-OS sans montage** : extrayez des fichiers actifs et supprimés depuis des disques non amorçables, des clés USB étrangères, des disques virtuels et des conteneurs forensiques couvrant Linux Ext, macOS HFS+/APFS (avec composition automatique Hangul NFD→NFC sous Linux et Windows), Windows NTFS et FAT/exFAT depuis n'importe quel système.
- **Un seul binaire statique et une bibliothèque Rust pour tout le flux d'incident** : vérifiez d'abord la santé S.M.A.R.T. (`necrofs smart` / `devices --smart`) ; créez une image d'un disque défaillant en brut (`--used-only`, `.zst`/`.gz`, fractionnement optionnels), E01 ou AFF4 ; lancez un clonage direct intelligent (`necrofs clone`) ; triez avec multi-hachage/IOC, chronologies MACB et bodyfiles Sleuth Kit ; contrôlez l'intégrité ; redimensionnez ou récupérez des partitions ; et n'effectuez des écritures sans montage ou des mises à zéro sélectives qu'avec autorisation explicite.

## Matrice de capacités

### Systèmes de fichiers (12 familles)

| Système de fichiers | Analyse et récupération (lecture seule) | Copie de fichiers actifs | Ciblage `--only` | `check` (lecture seule) | `check --repair` | `part resize` | `part format` | `fs put/mkdir/rm` | `wipe` |
|---|---|---|---|---|---|---|---|---|---|
| **Ext2 / Ext3 / Ext4** | Oui (`VERIFIED` via JBD2) | Oui | Oui | Oui | Réparation sûre sélective | Oui (agrand. et réduct.) | Ext4 | Oui | Oui (dont JBD2) |
| **XFS (v4 / v5 CRC32C)** | Oui (`RECORDED_RUN` / `HEURISTIC` via AGI/log) | Oui | Oui | Oui | Refusé (`XFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **Btrfs (mono-disque)** | Oui (instantanés, orphelins, zlib/LZO/zstd) | Oui | Oui | Oui | Refusé (`BTRFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **F2FS** | Oui (doubles checkpoints, NAT/SIT, orphelins) | Oui | Oui | Oui | Refusé (`F2FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **OpenZFS (mono-vdev / miroir)** | Oui (instantanés, checkpoints, LZ4/gzip/zstd) | Oui | Oui | Oui | Refusé (`ZFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **ISO 9660 (Joliet / Rock Ridge)** | Oui (fichiers actifs) | Oui | Oui | Oui | Refusé (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **UDF 2.60** | Oui (fichiers actifs) | Oui | Oui | Oui | Refusé (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **SquashFS v4.0 (gzip/LZ4/zstd)** | Oui (fichiers actifs) | Oui | Oui | Oui | Refusé (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **FAT12 / FAT16 / FAT32** | Oui (`RECORDED_RUN` / `HEURISTIC`) | Oui | Oui | Oui | Réparation sûre sélective | FAT16/32 (agrand. et réduct.) | FAT16/32 | FAT16/32 | Oui |
| **exFAT** | Oui (`RECORDED_RUN` / `HEURISTIC`) | Oui | Oui | Oui | Réparation sûre sélective | Oui (agrand. et réduct.) | Oui | Oui | Oui |
| **NTFS** | Oui (`MFT_RESIDENT` / `RECORDED_RUN` / `HEURISTIC`) | Oui | Oui | Oui | Réparation sûre sélective | Oui (agrand. et réduct.) | Oui | Oui | Oui (dont `$UsnJrnl`) |
| **HFS+ / HFSX** | Oui (`VERIFIED` via journal) | Oui | Oui | Oui | Réparation sûre sélective | Oui (agrand. et réduct.) | — | Oui | Oui (dont journal) |
| **APFS (non chiffré)** | Oui (`SNAPSHOT` / `CHECKPOINT` / `MAPPED_ORPHAN`) | Oui | Oui | Oui | Refusé (`APFS_REPAIR_UNSUPPORTED`) | Refusé (`APFS_RESIZE_UNSUPPORTED`) | — | Refusé (`FS_WRITE_UNSUPPORTED`) | Refusé (`APFS_COW_UNSUPPORTED`) |

### Conteneurs de disques et d'images forensiques

Détection automatique strictement par octets magiques (jamais par la seule extension). Aucun code GPL et aucune bibliothèque d'exécution supplémentaire.

| Conteneur | Entrée transparente (lecture seule) | Sortie `image create` | Notes |
|---|---|---|---|
| **Raw** (`.img`, `.dd`) | Oui | Oui (`--compress none\|zst\|gzip`, `--split`) | Nouvelles tentatives sur secteurs défectueux, reprise (non compressé, non fractionné) |
| **E01 / EWF v1** (`.E01`, `.E02`…) | Oui (simple et multi-segments) | Oui (deflate, `--split`/`--segment-size` optionnels) | Métadonnées affaire/preuve/examinateur, MD5 + SHA-1 + SHA-256 ; EWF v2 refusé (`EWF_V2_UNSUPPORTED`) |
| **AFF4 v1.0** (`.aff4`, ZIP64) | Oui (ImageStream et `aff4:Map`) | Oui (`--compression stored\|deflate\|snappy\|lz4`) | Détection stricte de `information.turtle` ; chiffré refusé (`AFF4_ENCRYPTED`) |
| **VHD** (fixe / dynamique) | Oui | — | Différentiel refusé |
| **VHDX** (fixe / dynamique) | Oui (validé CRC-32C) | — | Différentiel / relecture de journal en attente refusés |
| **QCOW / QCOW2** (v1–v3) | Oui (deflate) | — | Backing file, chiffré et zstd refusés |
| **VMDK** (`KDMV` sparse / streamOptimized / flat) | Oui | — | Multi-extent, parent et traversée refusés |
| **VDI** (fixe / dynamique) | Oui | — | Carte de blocs en Rust pur |
| **DMG** (Apple UDIF) | Oui (raw, zero, zlib, LZFSE) | — | Chiffré, ADC, bzip2 et LZMA refusés |

## Installation et démarrage rapide

Téléchargez l'archive adaptée à votre plateforme sur la [page des versions](https://github.com/ziozzang/necrofs/releases), vérifiez `SHA256SUMS` et extrayez le binaire statique unique.

| Système | Archive |
|---|---|
| Linux, Intel ou AMD | `necrofs-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM | `necrofs-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple Silicon | `necrofs-VERSION-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `necrofs-VERSION-x86_64-apple-darwin.tar.gz` |
| Windows, Intel ou AMD | `necrofs-VERSION-x86_64-pc-windows-msvc.zip` |

Les binaires ne sont pas signés : sous macOS, lancez `xattr -d com.apple.quarantine necrofs` ; sous Windows, choisissez « Informations complémentaires » → « Exécuter quand même ». Pour compiler depuis les sources (Rust 1.100+ et un compilateur C) : `cargo build --release`.

Mettez à jour via GitHub Releases (vérifié avec `SHA256SUMS` avant remplacement) :

```sh
necrofs update --check   # vérifier uniquement
necrofs update           # télécharger, vérifier SHA-256 et remplacer le binaire
```

Les exécutions CLI interactives font une vérification quotidienne silencieuse en arrière-plan (désactivée hors ligne, dans les tubes, avec `--agent`, en TUI ou avec `NECROFS_NO_UPDATE_CHECK=1`).

### Démarrage rapide de l'interface à deux panneaux (TUI)

La lecture des disques physiques requiert les droits administrateur (`sudo` sous Linux/macOS, « Exécuter en tant qu'administrateur » sous Windows). Les fichiers image n'en nécessitent aucun.

```sh
sudo ./necrofs                       # ouvrir l'interface à deux panneaux et choisir un disque
./necrofs tui --source disk.img      # ouvrir directement une image ou un conteneur forensique
./necrofs --lang fr                  # forcer la langue française au lancement
```

1. **Choisir une cible** (à gauche : disques/images, à droite : partitions et zones). Appuyez sur **`p`** pour l'éditeur de partitions (**`s`** pour redimensionner, **`f`** pour formater), **`h`** pour la santé S.M.A.R.T., **`k`**/`R` pour contrôler ou réparer l'intégrité, **`g`** pour l'assistant d'imagerie et de clonage, **`U`** pour déverrouiller LUKS/BitLocker (saisie masquée), **`D`** pour comparer deux images ou **`A`** pour consulter les artefacts OS.
2. **Analyser** (`F2`) : Rapide (journal seul), Complète (journal + cartes orphelines + espace libre) ou Fichier précis (`--only`).
3. **Examiner et copier** : `F3` affiche un aperçu texte/hexa ; **`i`** bascule les colonnes forensiques (entropie, MIME, attributs, SHA-1/MD5) ; `F4` filtre par type (`ACT`/`SUPP`/`PRÉC`), état, anomalies et dates MACB ; `F6` affiche la chronologie de suppression et les preuves ; Espace marque les fichiers ; **`P`** copie un fichier hôte vers FAT16/32, exFAT, Ext2/3/4, NTFS ou HFS+/HFSX (avec garde d'écriture).
4. **Récupérer** (`F5`) : écrit les fichiers marqués sur un autre disque (`files/`, `files_partial/`, `manifest.json`).

Appuyez sur `F1` pour voir toutes les touches (chaque touche F a un équivalent lettre et `Esc`+chiffre). L'interface suit la langue du système sur 8 langues (`--lang en|ko|zh|ja|fr|de|pt|es` pour forcer, **`L`** fait défiler et affiche la langue active) ; les rapports et fichiers extraits sont identiques quelle que soit la langue.

| Choisir une cible | Chronologie et preuves |
|---|---|
| ![Disques et zones internes](docs/images/target.png) | ![Suppressions ordonnées et historique d'un fichier](docs/images/timeline.png) |

## Mode 1 — Récupération en lecture seule et copie sans montage

Toutes les commandes de ce mode ouvrent `--source` strictement en **`O_RDONLY`**. Fonctionnement identique sur disques physiques (`/dev/sdb`, `/dev/rdisk4`, `\\.\PhysicalDrive1`), `.img` bruts, conteneurs VM, `.E01` et `.aff4`.

```sh
# Découvrir les disques, partitions et signatures (même si la table a disparu)
necrofs devices                                                   # ajoutez --usb pour USB uniquement
necrofs devices --source /dev/sdb                                 # liste partitions, fs et container_info
necrofs inspect --source /dev/sdb --partition 2 --live-tree --json

# Sauvetage ciblé rapide (actifs + supprimés, ignore hachage complet et espace libre ; --catalog optionnel)
necrofs scan --only '*.docx' --source disk.img --partition 1
necrofs dump --only /work/report.pdf --source disk.img --partition 1 --target /other-disk/selected

# Analyse rapide par journal (secondes) vs analyse complète (reprise si interrompue, code 23)
necrofs scan --quick --source disk.img --partition 1
necrofs scan --source disk.img --partition 1 --catalog /other-disk/case.sqlite
necrofs filter --source disk.img --catalog /other-disk/case.sqlite --filter kind:deleted
necrofs dump --source disk.img --catalog /other-disk/case.sqlite --target /other-disk/recovered

# Export direct en archive (fichiers, manifest.json, recovery.log et SHA256SUMS — zéro fichier libre sur l'hôte)
necrofs dump --source disk.img --archive /other-disk/quarantine.tar.zst   # aussi .tar.gz, .tar

# Vérification préalable, plan agent et export image/bloc Ext4 sous Linux
necrofs doctor --source disk.img --target /other-disk/recovered
necrofs --agent plan --source disk.img --target /other-disk/recovered
necrofs dump --source disk.img --target restored.img --target-kind image --dry-run
```

- **Vocabulaire unifié du cycle de vie** : `LIVE` (`engine:live`, `status:LIVE`), `DELETED` et `PREV_VERSION` coexistent côte à côte. Les fichiers intacts vont dans `files/`, les fichiers partiels ou non vérifiés dans `files_partial/`, et l'état, les plages et le SHA-256 de chacun figurent dans `manifest.json`.
- **Transparence par système de fichiers** :
  - **Ext2/3/4** : le journal JBD2 est rejoué en mémoire (`VERIFIED` si blocs, taille et allocation concordent) ; les cartes orphelines et le carving complètent (limite par défaut : 4 096 fichiers / 1 Gio, ajustable via `--max-inferred-files` / `--max-inferred-bytes`).
  - **XFS (v4 / v5 CRC32C)** : B+trees de groupes d'allocation (`IABT`/`FIBT`), inodes v2/v3, forks local/extent/BMAP, répertoires v2/v3, xattrs et journal circulaire (`0xFEEDBABA`) ; `check` en lecture seule refuse la réparation (`XFS_REPAIR_UNSUPPORTED`).
  - **Btrfs (mono-disque)** : miroirs de superbloc (64 Kio / 64 Mio / 256 Gio), B-trees CoW, mappage chunks/stripes, instantanés/sous-volumes, feuilles orphelines et extents inline/zlib/LZO/zstd ; avertit honnêtement sur disques manquants, RAID5/6/10 et sommes non vérifiées (`BTRFS_REPAIR_UNSUPPORTED`).
  - **F2FS** : doubles checkpoints (`CP_UMOUNT_FLAG`, `CP_ERROR_FLAG`, `CP_FSCK_FLAG`), bitmaps NAT/SIT, dispositions nœud/inline/direct/indirect, scan orphelin et alerte `fscrypt` (`F2FS_ENCRYPTED`) ; réparation refusée (`F2FS_REPAIR_UNSUPPORTED`).
  - **OpenZFS** : labels vdev mono-vdev / miroir (L0–L3), `nvlist` XDR, anneau uberblock, instantanés et checkpoints, MicroZAP/FatZAP, horodatages MACB SA et znode hérités, vérification Fletcher-4/SHA-256 et LZ4/gzip/zstd ; réparation refusée (`ZFS_REPAIR_UNSUPPORTED`).
  - **ISO 9660 (Joliet / Rock Ridge), UDF 2.60 et SquashFS v4.0** : volumes optiques et compressés en lecture seule (fichiers actifs uniquement ; SquashFS gzip/LZ4/zstd) ; réparation refusée (`READONLY_FS_REPAIR_UNSUPPORTED`).
  - **FAT12/16/32 et exFAT** : ni journal ni date de suppression, donc jamais `VERIFIED` (`RECORDED_RUN` ou `HEURISTIC` avec `reused_by`). Compare automatiquement FAT1/FAT2 et la zone de démarrage de secours exFAT.
  - **HFS+ / HFSX** : Allocation File, B-trees Catalog/Extents Overflow, noms UTF-16BE (NFD→NFC sous Linux/Windows), branches de ressources, liens physiques et journal circulaire complet (`VERIFIED` si intact et non alloué).
  - **APFS (non chiffré)** : `NXSB`/`APSB` vérifiés Fletcher-64, clones (`CLONED_EXTENT`), `decmpfs` (zlib/LZVN/LZFSE) et trois niveaux honnêtes : `SNAPSHOT` (`engine:snapshot`), `CHECKPOINT` (`engine:checkpoint`) et `MAPPED_ORPHAN` (`engine:orphan`). APFS chiffré est signalé avec `ENCRYPTED_APFS`.
  - **NTFS** : `$MFT` (dont `$MFT` fragmenté et `$MFTMirr`), fixups USA, `$ATTRIBUTE_LIST`, noms UTF-16LE, plages creuses, LZNT1 pur Rust, ADS nommés (`file:stream`), dates de suppression `$UsnJrnl:$J` (V2/V3) et en-têtes `$LogFile`. Niveaux : `MFT_RESIDENT`, `RECORDED_RUN`, `HEURISTIC`, `PARTIAL`, `TRIMMED_SUSPECT`. BitLocker/EFS signalés sans deviner.

## Mode 2 — Forensique avancée et contrôle d'intégrité

### Santé S.M.A.R.T. avant récupération et identité matérielle (`necrofs smart`)

Lisez directement l'état des disques NVMe/ATA sans appeler `smartctl` (strictement lecture seule, 0 octet écrit, autorisé avec `--agent`) :

```sh
necrofs devices --smart                                  # ajouter le résumé S.M.A.R.T. aux disques physiques
necrofs smart --source /dev/nvme0n1 --json               # NVMe Identify + Log Page 0x02 / ATA via SAT-4
necrofs smart --source disk.img --json                   # signale honnêtement NOT_A_PHYSICAL_DISK
```

Marque les disques défaillants `CRITICAL_IMAGING_RECOMMENDED` et conseille de créer une image immédiatement avant l'analyse.

### Vérificateur multiplateforme intégré (`necrofs check`)

Inspecte les tables GPT/MBR et les 12 familles de systèmes de fichiers en lecture seule par défaut (y compris dans les conteneurs virtuels/forensiques) :

```sh
necrofs check --source disk.E01 --json                                 # lecture seule (0 octet écrit)
necrofs check --source disk.img --partition 1 --repair --dry-run       # aperçu des réparations sûres
necrofs check --source disk.img --repair --out-image repaired.img      # garde --source O_RDONLY
```

L'option `--repair` applique les corrections sûres (restauration de superbloc/boot/GPT de secours, synchronisation FAT1→FAT2, recalcul somme/FSInfo, récupération de bitmaps orphelins propres). Les blocs croisés, journaux sales/`$LogFile` NTFS, B-trees cassés et APFS (`APFS_REPAIR_UNSUPPORTED`) sont refusés avec conseil de faire `dump` en lecture seule puis `fsck`/`chkdsk`/`diskutil`.

### Multi-hachage, filtres MACB, détection d'anomalies, grep et bodyfile

Chaque `scan`, `filter` et `dump` calcule en une passe **SHA-256, SHA-1, MD5**, l'**entropie de Shannon** et le **type MIME** par octets magiques sans lecture supplémentaire :

```sh
# Correspondance IOC par liste de hachages et exclusion de liste blanche
necrofs scan --source case.E01 --hashset iocs.txt --exclude-hashset nsrl.txt --json

# Recherche de contenu en flux (insensible à la casse optionnelle)
necrofs scan --source disk.img --grep "password" --grep-ignore-case --json

# Filtres MACB + atime et indicateurs d'anomalies (TIMESTOMP_SUSPECT, HIGH_ENTROPY_MISMATCH, EXT_MIME_MISMATCH)
necrofs filter --source disk.img --filter "created>=1700000000" --filter "atime>=1700000000"
necrofs filter --source disk.img --filter "flag:TIMESTOMP_SUSPECT"
necrofs filter --source disk.img --filter "flag:EXT_MIME_MISMATCH" --filter "mime:image/*"

# Bodyfile mactime Sleuth Kit à 11 champs et chronologies CSV MACB
necrofs timeline --source case.E01 --format bodyfile > bodyfile.txt
necrofs timeline --source case.E01 --format csv > timeline.csv
```

### Acquisition forensique et imagerie (`necrofs image`)

```sh
# Sauvegarde brute avec carte des secteurs défectueux et reprise
necrofs image create --source /dev/sdb --out /other-disk/backup.img --map /other-disk/backup.map.json --resume

# Compression zstd ou gzip en flux + fractionnement (enregistre raw_sha256 et compressed_sha256)
necrofs image create --source /dev/sdb --out /other-disk/backup.img.zst --compress zst --split 4GiB

# Imagerie intelligente façon Norton Ghost (ignore les blocs libres des volumes propres pris en charge)
necrofs image create --source /dev/sdb --out /other-disk/used.img --used-only

# Image forensique E01 (EWF v1) multi-segments avec métadonnées d'affaire
necrofs image create --source /dev/sdb --format e01 --split 2GiB --out /other-disk/case01.E01 \
  --case-number 2026-01 --evidence-number EV-01 --examiner "Alice" --description "Clé USB"

# Image forensique AFF4 v1.0 ZIP64 (stored, deflate, snappy ou lz4)
necrofs image create --source /dev/sdb --format aff4 --compression lz4 --out /other-disk/case01.aff4

# Restauration brute ou conteneur vers une cible démontée non système (relecture SHA-256 par défaut)
necrofs image write --source /other-disk/case01.E01 --target /dev/sdc --dry-run

# Clonage direct intelligent disque/partition (auto-extension, auto-réduction sûre, régénération GUID GPT)
necrofs clone --source old.img --target new.img --smart --auto-expand --new-uuids --dry-run
necrofs clone --source big.img --target small.img --smart --auto-shrink --dry-run

# Flux d'image brute/compressée vers stdout (aucun espace temporaire local ; --meta sauve le JSON)
necrofs image create --source /dev/sdb --out - --compress zst --meta /other-disk/backup.json > backup.img.zst
```

### Comparaison, artefacts OS, sculpture, YARA-lite, rapports, déverrouillage et serveur HTTP

Toutes les opérations ci-dessous sont strictement en lecture seule (0 octet écrit, autorisées avec `--agent`) :

```sh
# Comparer deux images sur les 12 familles de systèmes (signale rançongiciels suspects et --blocks optionnel)
necrofs diff --before before.img --after after.img --blocks --block-size 4096 --json

# Extraire les artefacts OS (lignes SQLite supprimées, .lnk, .pf, .evtx, ruches Registre, Zone.Identifier, quarantine)
necrofs artifacts --source disk.img --partition 1 --kind all --json

# Sculpture universelle d'espace non alloué (14+ formats ; ignore les blocs alloués si le bitmap est sain)
necrofs carve --source disk.img --partition 1 --types pdf,png,jpg,zip,sqlite --out /other-disk/carved

# Règles YARA-lite sans dépendance externe sur les 12 familles de systèmes de fichiers
necrofs scan --source disk.img --rules ioc.yar --filter flag:YARA_MATCH --json

# Rapport forensique hors ligne HTML ou Markdown autonome (CSS en ligne seul, zéro CDN/JS/polices)
necrofs report --source after.img --before before.img --out case.html --rules ioc.yar --include-artifacts --include-check --include-smart

# Lire des volumes chiffrés/empilés avec clés fournies uniquement (LUKS1/2, BitLocker, LVM2, mdadm RAID0/1/5)
necrofs scan --source luks.img --passphrase-file key.txt
necrofs scan --source bitlocker.img --recovery-key-file recovery48.txt
necrofs scan --source raid0.img --member raid1.img

# Servir un disque/image/conteneur en lecture seule via HTTP/1.1 byte ranges (écritures refusées en 405)
necrofs serve --source disk.img --bind 127.0.0.1:8787 --token-file serve.token

# Inspecter ou récupérer depuis une image HTTP/HTTPS distante avec en-têtes d'authentification
necrofs devices --source http://127.0.0.1:8787/disk.img --http-token-file serve.token
necrofs artifacts --source http://127.0.0.1:8787/disk.img --partition 1 --kind sqlite --http-header "X-Case-Id: 42" --json
```

### v1.2.0 Carte visuelle des secteurs, éditeur de métadonnées, TUI et interopérabilité étendue

- **Carte 2D des secteurs & inspecteur Hex+ASCII (`necrofs map`, TUI `M`)** : vue en lecture seule façon Norton Disk Doctor (`Bad > Metadata > Journal > Deleted > Used > Free`), zoom, superposition de mapfile de secours et dump Hex+ASCII annoté (autorisé avec `--agent`).
- **Éditeur de métadonnées sans montage (`necrofs meta show|set`, TUI `E`)** : modifie labels, UUID/séries, identifiants GPT/MBR et drapeaux sales sur Ext2/3/4, FAT16/32, exFAT, NTFS, HFS+/HFSX, XFS v4/v5 et GPT/MBR en préservant sommes de contrôle et sauvegardes. Simulation par défaut, `--shadow-overlay`/`--out-image`, écriture directe protégée par approbation humaine et sauvegarde `NFOVL001` (`kernel_notified: false`).
- **Flux TUI enrichis (8 langues)** : assistant de secours multi-passes (`g`), export `F5` vers une nouvelle image GPT `.img` (FAT32/exFAT/Ext4/NTFS), recherche rapide ciblée `O` (CLI `scan --stop-after <COUNT>`), diagnostic de démarrage `B` en lecture seule et menus déroulants adaptés aux petits terminaux.
- **Interopérabilité OS étendue** : ISO 9660 (`xorriso` Joliet/Rock Ridge, correctif fichiers vides partageant le même LBA), SquashFS v4, UDF, macOS APFS (`hdiutil` UDRW/UDZO, correctifs `0xD8`/`OMAP_VAL_DELETED`/`xp_desc_blocks`) et OpenZFS (saut conditionnel).

### v1.1.0 Récupération profonde, sauvetage, réparation de démarrage et overlay shadow

- **Overlay Copy-on-Write shadow (`NFOVL001`)** : `--shadow-overlay <PATH>` sur `check --repair`, `part`, `fs put|mkdir|rm` et `boot repair` conserve `--source` en `O_RDONLY` ; `--overlay <PATH>` prévisualise dans toutes les commandes de lecture (y compris `boot check`). `necrofs overlay inspect|apply|rollback` fonctionne en simulation par défaut avec sauvegarde `.nfovlbak` et contrôle d'empreinte (`OVERLAY_SOURCE_MISMATCH`).
- **Imagerie de sauvetage multi-passes (`necrofs image rescue`)** : mapfile compatible `ddrescue` (`--resume`, zéro relecture), priorité aux métadonnées et fichiers actifs, et copie en 4 phases (rapide, scrape, découpage, réessai).
- **Diagnostic et réparation de démarrage sans montage (`necrofs boot check|repair`)** : UEFI ESP PE, ruches Windows BCD `regf` GUID/MBR, Linux `systemd-boot`/GRUB/`/etc/fstab` UUID/PARTUUID et drapeaux MBR ; simulation par défaut, sauvegarde `.nfpart`, `--out-image`/`--shadow-overlay`, écriture disque uniquement (`kernel_notified: false`).
- **Repli d'en-têtes de secours, rollback Btrfs/F2FS et carving fragmenté** : VBR de secours FAT32/exFAT/NTFS, en-tête alternatif HFS+/HFSX, superbloc AG1 XFS, rollback Btrfs `super_roots[4]`, double checkpoint F2FS et `necrofs carve --fragmented` (PNG, SQLite, JPEG).
- **Écriture B-tree grands répertoires NTFS** : promotion `$INDEX_ALLOCATION`, scissions hauteur ≥ 2 et rééquilibrage `fs rm` (testé avec 85 fichiers `mkntfs`).
- **Scan en flux continu et sparkline** : le TUI permet de parcourir, prévisualiser et exporter pendant le scan (pause auto lors de la récupération) avec barre inférieure `▁▂▃▄▅▆▇█`, MiB/s, position/taille de bloc, écoulé/ETA et `z` pause / `Z` arrêt (8 langues). CLI `scan --stream` émet du NDJSON avec commits SQLite WAL.

## Utiliser comme bibliothèque Rust

Désactivez les fonctionnalités par défaut (`cli`, `tui`, `update`) pour intégrer le moteur léger sans `clap`, `crossterm`, `unicode-width` ni `ureq` :

```toml
[dependencies]
necrofs = { version = "1.2.0", default-features = false }
```

```rust
use necrofs::{
    disk::probe_disk,
    forensics::{compute_hashes, detect_mime},
    scan::{ScanOptions, scan_image},
    smart::decode_nvme_smart,
};

let summary = probe_disk("disk.img")?;
let report = scan_image("disk.img", &ScanOptions { partition: Some(1), ..Default::default() })?;
let digest = compute_hashes(b"%PDF-1.7 sample");
assert_eq!(detect_mime(b"%PDF-1.7"), Some("application/pdf"));
// Décodage S.M.A.R.T. hors ligne : decode_nvme_smart(&log_page_512, Some(&identify_4096))?;
```

Indicateurs disponibles : `cli` (`dep:clap`), `tui` (`cli`, `dep:crossterm`, `dep:unicode-width`), `update` (`dep:ureq`) ; `default = ["cli", "tui", "update"]`. Modules publics : `disk`, `scan` (`catalog`, `filters`), `extract` (`filters`, `verify`), `check`, `forensics`, `smart`, `part`, `part_resize`, `image`, `diff`, `artifacts`, ainsi que `BlockReader`, `Error` et `Result`.

## Utiliser depuis C ou Python (`ffi/`, `python/`)

Le membre d'espace de travail `ffi/` (`necrofs-ffi`) expose la bibliothèque en lecture seule via une petite ABI C : chaque fonction prend un chemin source et un objet JSON d'options facultatif, puis retourne un document JSON. `cargo build --release -p necrofs-ffi` produit `libnecrofs_ffi.so` / `.dylib` / `necrofs_ffi.dll` et la bibliothèque statique `libnecrofs_ffi.a` / `necrofs_ffi.lib` dans `target/release/`. L'en-tête [`ffi/include/necrofs.h`](ffi/include/necrofs.h) documente la propriété : libérez les résultats avec `necrofs_string_free`, `necrofs_last_error()` décrit la dernière erreur du thread en `{"code", "message"}`, et aucune panique Rust ne traverse la frontière. Seules les opérations en lecture seule sont exportées (`probe`, `scan`, `extract` vers un stockage séparé, `check`, `smart_decode`, `hash_file`).

```c
#include "necrofs.h"
char *json = necrofs_scan("disk.img", "{\"partition\":1,\"filters\":[\"kind:deleted\"]}");
if (json) { puts(json); necrofs_string_free(json); } else { puts(necrofs_last_error()); }
```

Le paquet Python [`python/necrofs`](python/README.md) charge la bibliothèque partagée via `ctypes` (depuis `$NECROFS_LIB` ou le dossier du paquet) et retourne des dictionnaires Python en levant `necrofs.NecrofsError` en cas d'échec :

```python
import necrofs  # PYTHONPATH=python NECROFS_LIB=target/release/libnecrofs_ffi.so
report = necrofs.scan("disk.img", partition=1, only=["*.pdf"])
result = necrofs.extract("disk.img", "/mnt/other/recovered", partition=1, only=["*.pdf"])
assert result["verify_failures"] == 0  # chaque fichier relu et vérifié par SHA-256
```

`cargo test -p necrofs-ffi` (ou `cargo test --workspace`) exécute les tests Rust C-ABI, lie un programme C de vérification avec `cc` et lance `python/tests` via pytest ou unittest sur des images FAT32 et Ext4 synthétiques.

## Mode 3 — Outil de partitions (`necrofs part` et TUI `p`)

Gérez les tables GPT/MBR et redimensionnez hors ligne partitions et systèmes de fichiers sur disques bruts ou `.img` bruts via la CLI (`necrofs part ...`) ou la TUI (**`p`** sur l'écran cible, **`s`** pour redimensionner).

```sh
# Inspection en lecture seule, récupération de signatures et aperçu dry-run (0 octet écrit)
necrofs part list --source copy.img
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part recover --source copy.img --dry-run
necrofs part repair --source copy.img --dry-run

# Redimensionnement hors ligne partition + système (--out-image garde --source O_RDONLY)
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part resize --source copy.img --partition 1 --size max --dry-run

# Formatage de partition en Rust pur (FAT16/32, exFAT, Ext4, NTFS ; dry-run par défaut)
necrofs part format --source copy.img --partition 1 --fs ext4 --label DATA --dry-run

# Sauvegarde et retour arrière octet par octet (.nfpart vérifié SHA-256)
necrofs part backup --source copy.img --out table.nfpart
necrofs part restore-backup --source copy.img --backup table.nfpart --dry-run
```

- Sous-commandes : `list`, `init`, `add`, `delete`, `edit`, `grow`, `resize`, `format`, `repair`, `recover`, `backup`, `restore-backup`.
- **Ordre sûr et écritures disque seul** : la réduction déplace les données finales et synchronise le système **avant** de réduire la partition ; l'agrandissement étend la partition et synchronise **avant** d'agrandir le système. Écrit uniquement dans les secteurs disque/image (`sync_all()`, `kernel_notified: false` — pas de `BLKPG`, `BLKRRPART` ni `IOCTL_DISK_UPDATE_PROPERTIES`). Rebranchez le disque ou lancez `partprobe` pour recharger côté OS.
- Sauvegarde `.nfpart` automatique avant écriture (sauf `--no-backup`). Refuse les conteneurs (`READONLY_CONTAINER`), systèmes sales (`DIRTY_FILESYSTEM`), espace insuffisant (`INSUFFICIENT_SPACE`), chevauchements (`OVERLAPPING_PARTITION`), volumes chiffrés (`ENCRYPTED_FILESYSTEM`) et APFS (`APFS_RESIZE_UNSUPPORTED`).

## Mode 4 — Opérations explicitement protégées en écriture

Toutes les commandes normales d'inspection et de récupération restent strictement `O_RDONLY`. Toute commande susceptible de modifier des octets exige des confirmations explicites :

```sh
# Copie, création de dossier et suppression sans montage (FAT16/32, exFAT, Ext2/3/4, NTFS, HFS+/HFSX)
necrofs fs put --source disk.img --file report.txt --dest /report.txt --dry-run
necrofs fs mkdir --source disk.img --path /notes --out-image updated.img
necrofs fs rm --source disk.img --path /old.txt --dry-run

# Mise à zéro sélective des données, métadonnées et journaux correspondants
necrofs wipe --source copy.img --match "secret.txt" --dry-run
necrofs wipe --source copy.img --match "secret.txt" --out-image sanitized.img
necrofs wipe --source copy.img --match "secret.txt" --clear-journal --allow-write --i-understand-this-erases
```

### Portes de sécurité unifiées

| Commande | Mode par défaut | Mode copie (garde `--source` `O_RDONLY`) | Confirmation écriture sur place | Écriture `--agent` sur place | Disque monté / système | Conteneurs |
|---|---|---|---|---|---|---|
| `smart` / `devices --smart` | Lecture seule (0 o) | — | — | Autorisé (lecture seule) | Requête lecture seule | Signale `NOT_A_PHYSICAL_DISK` |
| `diff` / `artifacts` / `carve` / `report` | Lecture seule (0 o) | — | — | Autorisé (lecture seule) | Montage RO sûr | Autorisé (lecture seule, HTTP distant inclus) |
| `serve` | Lecture seule HTTP/1.1 (`405` en écriture) | — | — | Autorisé (lecture seule) | Montage RO sûr | Servi en lecture seule ; hors loopback exige auth ou `--allow-unauthenticated` |
| `check` (sans `--repair`) | Lecture seule (0 o) | — | — | Autorisé (lecture seule) | Avertit sur montage RO | Autorisé (lecture seule, HTTP distant inclus) |
| `check --repair` | `--dry-run` (0 o) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <SOURCE_EXACTE>` | Refusé (code 22, `HUMAN_REQUIRED`) | Refusé (code 22) | Refusé (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `fs put/mkdir/rm` | `--dry-run` (0 o) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <SOURCE_EXACTE>` | Refusé (code 22, `HUMAN_REQUIRED`) | Refusé (code 22) | Refusé (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `part` (modif.) / `resize` | `--dry-run` (0 o) | `--out-image NEW_FILE` (`resize`) | `--allow-write` + `--i-understand-this-erases <SOURCE_EXACTE>` | Refusé (code 22, `HUMAN_REQUIRED`) | Refusé (code 22) | Refusé (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `wipe` | `--dry-run` (0 o) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases` | Refusé (code 22, `HUMAN_REQUIRED`) | Refusé (code 22) | Refusé (brut seul ; distant code 22) |
| `image write` | `--dry-run` (0 o) | — | `--allow-write` + `--i-understand-this-erases` | Refusé (code 22, `HUMAN_REQUIRED`) | Cible refusée (code 22) | Décompressé en lecture seule en source |
| `clone` | `--dry-run` (0 o) | — | `--allow-write` + `--i-understand-this-erases <CIBLE_EXACTE>` | Refusé (code 22, `HUMAN_REQUIRED`) | Cible refusée (code 22) | Source décompressée ; cible refusée (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |

## Limites connues

- Impossible de récupérer des données écrasées sur place ou effacées par SSD TRIM. La mise à zéro logique (`wipe`) sur SSD/NVMe/USB flash ne garantit pas l'effacement physique des cellules à cause du wear leveling FTL (`SSD_WEAR_LEVELING_CAVEAT`).
- Impossible de déverrouiller les volumes chiffrés sans phrase secrète, clé maître ou clé de récupération BitLocker à 48 chiffres fournie par l'utilisateur (`UNLOCK_FAILED`, code 20). BitLocker AES-CBC/Elephant ancien, TPM seul sans protecteur de récupération, EFS, FileVault et APFS chiffré matériellement sur Apple Silicon ne sont pas pris en charge.
- Impossible de lire les pools fins LVM2, RAID6/10, les pools ZFS chiffrés ou multi-vdev RAID-Z (`ZFS_ENCRYPTED`, `ZFS_MISSING_VDEV`) ou les systèmes hors des 12 familles prises en charge (Ext2/3/4, XFS, Btrfs, F2FS, OpenZFS, ISO 9660, UDF 2.60, SquashFS v4.0, FAT12/16/32, exFAT, NTFS, HFS+/HFSX et APFS non chiffré). Les sources HTTP/HTTPS distantes sont strictement en lecture seule (`REMOTE_SOURCE_READONLY`, code 22) et ne gèrent pas encore le déverrouillage de gestionnaires de volumes.
- Impossible de lire EWF v2 (`.Ex01`, `EWF_V2_UNSUPPORTED`), AFF4 chiffré (`AFF4_ENCRYPTED`), les conteneurs VM différentiels/backing-file/chiffrés ou QCOW2 zstd.
- Pas de réparation, redimensionnement, écriture sans montage ni effacement sélectif sur APFS ; XFS, Btrfs, F2FS, OpenZFS, ISO 9660, UDF et SquashFS v4 sont en lecture seule (`XFS_REPAIR_UNSUPPORTED`, `BTRFS_REPAIR_UNSUPPORTED`, `F2FS_REPAIR_UNSUPPORTED`, `ZFS_REPAIR_UNSUPPORTED`, `READONLY_FS_REPAIR_UNSUPPORTED`) ; `fs` couvre FAT16/32, exFAT, Ext2/3/4, NTFS et HFS+/HFSX (APFS et FAT12 renvoient `FS_WRITE_UNSUPPORTED` ; BitLocker renvoie `BITLOCKER_ENCRYPTED`).
- Btrfs mono-disque ne reconstruit pas RAID5/6/10 ni les disques manquants (`BTRFS_RAID_UNSUPPORTED`, `BTRFS_MISSING_DEVICE`) ; F2FS ne déchiffre pas `fscrypt` (`F2FS_ENCRYPTED`) ; les ponts USB bloquant le pass-through S.M.A.R.T. renvoient `SMART_UNSUPPORTED_BY_BRIDGE`.
- La relecture redo/undo complète de NTFS `$LogFile` n'est pas documentée publiquement et n'est pas tentée ; les fichiers FAT/exFAT ne sont jamais marqués `VERIFIED` et n'ont pas d'horodatage de suppression.
- Exporter vers une nouvelle image Ext ou un périphérique bloc (`dump --target-kind image|block`) requiert `mke2fs`/`debugfs` sous Linux (les exports dossier et `--archive` fonctionnent sur tous les OS).
- **Portée des tests** :
  - **Interopérabilité réelle avec les outils OS vérifiée** (`tests/os_interop.rs`, job CI `interop` Ubuntu & macOS, sans montage / `/dev` / `sudo`) : Ext2/3/4 (`e2fsprogs`), FAT16/32 (`dosfstools`), exFAT (`exfatprogs`), NTFS (`ntfs-3g`), XFS (`xfsprogs`), Btrfs (`btrfs-progs`), F2FS (`f2fs-tools`), VHD/VHDX/QCOW2/VMDK (`qemu-utils`), macOS HFS+ et DMG `UDRW`/`UDZO`/`ULFO` (`hdiutil`), ainsi que `part format` vérifié par `fsck.vfat`/`fsck.exfat`/`e2fsck`/`ntfsfix`.
  - **Images synthétiques selon spécification uniquement** : OpenZFS, ISO 9660, UDF 2.60 et SquashFS v4.0 (pas encore testés contre `zpool`, `genisoimage`, `mkudffs` ni `mksquashfs`), requêtes matérielles S.M.A.R.T., volumes chiffrés/empilés (`lvm2`/`mdadm`/`cryptsetup`/BitLocker), disques physiques USB/NVMe/SATA et `chkdsk` natif Windows. Travaillez toujours sur une copie image si possible.

## Carte de la documentation

| Document | Objet |
|---|---|
| [SPEC.md](docs/SPEC.md) · [한국어](docs/SPEC.ko.md) | Spécification complète des fonctionnalités, schémas, conteneurs et sécurité |
| [ONDISK.md](docs/ONDISK.md) · [한국어](docs/ONDISK.ko.md) | Registre des structures sur disque (Ext, XFS, Btrfs, F2FS, FAT/exFAT, HFS+/HFSX, APFS, NTFS, conteneurs VM & E01/AFF4, GPT/MBR/`.nfpart`) |
| [DECISIONS.md](docs/DECISIONS.md) · [한국어](docs/DECISIONS.ko.md) | Décisions d'architecture séquentielles (`D1`–`D165`) |
| [TESTING.md](docs/TESTING.md) · [한국어](docs/TESTING.ko.md) | Stratégie de test, jeux d'essai et suites de vérification |
| [PLATFORMS.md](docs/PLATFORMS.md) · [한국어](docs/PLATFORMS.ko.md) | Détails internes Linux, macOS et Windows et matrice de contrôle |
| [PROGRESS.md](docs/PROGRESS.md) · [한국어](docs/PROGRESS.ko.md) | Preuves de vérification étape par étape et journaux de tests |
| [CHANGELOG.md](CHANGELOG.md) | Historique des versions (`0.2.0`–`1.2.0`) |
| [docs/agent/](docs/agent/workflow.md) · [한국어](docs/agent/workflow.ko.md) | Manuel intégré (`necrofs agent-guide`) : flux, sécurité, codes de sortie, filtres, moteurs, sorties, limites, dépannage |
| [docs/design/necrofs-v0.2-review.md](docs/design/necrofs-v0.2-review.md) · [한국어](docs/design/necrofs-v0.2-review.ko.md) | Revue de conception historique v0.2 (conservée pour traçabilité) |
| [AGENTS.md](AGENTS.md) · [한국어](AGENTS.ko.md) | Guide des contributeurs du dépôt |

SQLite est compilé en interne (`rusqlite` bundled), donc la compilation ne demande que Rust et un compilateur C. Lancez `cargo test --test portable` pour le flux portable sur tout OS ; la suite Linux complète (`cargo test`) utilise aussi Python 3.11+, zstd et e2fsprogs.

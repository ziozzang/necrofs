# necrofs

[English](README.md) · [한국어](README.ko.md) · [简体中文](README.zh.md) · [日本語](README.ja.md) · [Français](README.fr.md) · **Deutsch** · [Português](README.pt.md) · [Español](README.es.md)

Plattformübergreifendes Werkzeug ohne Einhängen für Datenrettung, forensische Analyse, S.M.A.R.T.-Zustandsprüfung, intelligentes Imaging und Klonen, Zwei-Abbild-Vergleich, Extraktion von OS-Artefakten, universelles Carving unzugeordneten Speichers, YARA-lite-Regelprüfung, Offline-HTML/Markdown-Berichte, Entsperren verschlüsselter Volumes (mit Benutzer-Schlüsseln), Integritätsprüfung, Partitionsformatierung in reinem Rust und schreibgeschützten HTTP-Beweisserver — als einzelne statische Binärdatei, einbettbare Rust-Bibliothek **und** C-/Python-Anbindungen. necrofs liest physische Laufwerke, rohe `.img`-Dateien, virtuelle Datenträgercontainer (`.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`), forensische Abbilder (`.E01`, `.aff4`) und entfernte HTTP/HTTPS-Byte-Range-URLs direkt und **standardmäßig schreibgeschützt** — ganz ohne Kernel-Mount unter Linux, macOS und Windows.

![Gelöschte Dateien links, Rettungsordner rechts](docs/images/files.png)

> **Zuerst: Laufwerk nicht mehr benutzen.** Jeder Schreibvorgang kann gelöschte Daten endgültig überschreiben. Hängen Sie das Laufwerk aus und speichern Sie gerettete Dateien auf einem anderen Datenträger.

## Von Ransomware oder einem Festplattenausfall betroffen?

Ziehen Sie das Kabel ab, booten oder mounten Sie das betroffene Laufwerk **nicht** und prüfen Sie es streng schreibgeschützt von einem anderen Rechner aus.

- **Gelöschte Originale retten, bevor sie verschwinden**: Viele Ransomware-Familien schreiben verschlüsselte Kopien in neue Dateien und löschen die Originale oder lassen Schnappschüsse und Journalspuren vor dem Vorfall intakt. Durch direktes Lesen roher Bytes ohne Mount rettet necrofs gelöschte Originale aus **Ext3/Ext4-JBD2-Journalen**, **APFS-Schnappschüssen und -Prüfpunkten**, **kreisförmigen HFS+-Journalen**, **NTFS-`$MFT` / `$UsnJrnl`** und **FAT/exFAT-Verzeichniseinträgen** — bevor Starten oder Einhängen das Journal wiedergibt.
- **Betriebssystemübergreifende Rettung ohne Mount**: Extrahieren Sie aktive und gelöschte Dateien von nicht bootfähigen Laufwerken, fremden USB-Sticks, VM-Platten und Forensik-Containern über Linux Ext, macOS HFS+/APFS (mit automatischer Hangul-NFD→NFC-Zusammensetzung unter Linux und Windows), Windows NTFS und FAT/exFAT auf jedem Betriebssystem.
- **Eine statische Binärdatei und Rust-Bibliothek für den gesamten Vorfallsprozess**: Prüfen Sie zuerst den S.M.A.R.T.-Zustand (`necrofs smart` / `devices --smart`); sichern Sie defekte Laufwerke als Rohabbild (optional `--used-only`, `.zst`/`.gz`, geteilt), E01 oder AFF4; klonen Sie direkt und intelligent (`necrofs clone`); sichten Sie mit Multi-Hash/IOC, MACB-Zeitachsen und Sleuth-Kit-Bodyfiles; prüfen Sie die Integrität; passen Sie Partitionen an oder stellen Sie sie wieder her; und führen Sie schreibgeschützte, streng abgesicherte Schreib- oder selektive Null-Überschreibvorgänge nur bei ausdrücklicher Freigabe aus.

## Funktionsmatrix

### Dateisysteme (12 Familien)

| Dateisystem | Schreibgeschütztes Scannen & Retten | Kopie aktiver Dateien | Gezieltes `--only` | `check` (nur lesen) | `check --repair` | `part resize` | `part format` | `fs put/mkdir/rm` | `wipe` |
|---|---|---|---|---|---|---|---|---|---|
| **Ext2 / Ext3 / Ext4** | Ja (`VERIFIED` via JBD2) | Ja | Ja | Ja | Selektiv sicher | Ja (wachsen & schrumpfen) | Ext4 | Ja | Ja (inkl. JBD2) |
| **XFS (v4 / v5 CRC32C)** | Ja (`RECORDED_RUN` / `HEURISTIC` via AGI/Log) | Ja | Ja | Ja | Abgelehnt (`XFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **Btrfs (Einzelgerät)** | Ja (Snapshots, Waisen, zlib/LZO/zstd) | Ja | Ja | Ja | Abgelehnt (`BTRFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **F2FS** | Ja (duale Prüfpunkte, NAT/SIT, Waisen) | Ja | Ja | Ja | Abgelehnt (`F2FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **OpenZFS (Einzel-vdev / Spiegel)** | Ja (Snapshots, Prüfpunkte, LZ4/gzip/zstd) | Ja | Ja | Ja | Abgelehnt (`ZFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **ISO 9660 (Joliet / Rock Ridge)** | Ja (aktive Dateien) | Ja | Ja | Ja | Abgelehnt (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **UDF 2.60** | Ja (aktive Dateien) | Ja | Ja | Ja | Abgelehnt (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **SquashFS v4.0 (gzip/LZ4/zstd)** | Ja (aktive Dateien) | Ja | Ja | Ja | Abgelehnt (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **FAT12 / FAT16 / FAT32** | Ja (`RECORDED_RUN` / `HEURISTIC`) | Ja | Ja | Ja | Selektiv sicher | FAT16/32 (wachsen & schrumpfen) | FAT16/32 | FAT16/32 | Ja |
| **exFAT** | Ja (`RECORDED_RUN` / `HEURISTIC`) | Ja | Ja | Ja | Selektiv sicher | Ja (wachsen & schrumpfen) | Ja | Ja | Ja |
| **NTFS** | Ja (`MFT_RESIDENT` / `RECORDED_RUN` / `HEURISTIC`) | Ja | Ja | Ja | Selektiv sicher | Ja (wachsen & schrumpfen) | Ja | Ja | Ja (inkl. `$UsnJrnl`) |
| **HFS+ / HFSX** | Ja (`VERIFIED` via Journal) | Ja | Ja | Ja | Selektiv sicher | Ja (wachsen & schrumpfen) | — | Ja | Ja (inkl. Journal) |
| **APFS (unverschlüsselt)** | Ja (`SNAPSHOT` / `CHECKPOINT` / `MAPPED_ORPHAN`) | Ja | Ja | Ja | Abgelehnt (`APFS_REPAIR_UNSUPPORTED`) | Abgelehnt (`APFS_RESIZE_UNSUPPORTED`) | — | Abgelehnt (`FS_WRITE_UNSUPPORTED`) | Abgelehnt (`APFS_COW_UNSUPPORTED`) |

### Datenträger- und Forensik-Container

Automatische Erkennung ausschließlich über magische Bytes (nie allein anhand der Dateiendung). Kein GPL-Quellcode und keine zusätzlichen Laufzeitbibliotheken.

| Container | Transparenter Lesezugriff | `image create`-Ausgabe | Hinweise |
|---|---|---|---|
| **Raw** (`.img`, `.dd`) | Ja | Ja (`--compress none\|zst\|gzip`, `--split`) | Wiederholungen bei Lesefehlern, Fortsetzen (unkomprimiert, ungeteilt) |
| **E01 / EWF v1** (`.E01`, `.E02`…) | Ja (einzel & mehrteilig) | Ja (deflate, optional `--split`/`--segment-size`) | Fall-/Beweis-/Prüfer-Metadaten, MD5 + SHA-1 + SHA-256; EWF v2 abgelehnt (`EWF_V2_UNSUPPORTED`) |
| **AFF4 v1.0** (`.aff4`, ZIP64) | Ja (ImageStream & `aff4:Map`) | Ja (`--compression stored\|deflate\|snappy\|lz4`) | Strikte `information.turtle`-Erkennung; verschlüsselt abgelehnt (`AFF4_ENCRYPTED`) |
| **VHD** (fest / dynamisch) | Ja | — | Differenziell abgelehnt |
| **VHDX** (fest / dynamisch) | Ja (CRC-32C geprüft) | — | Differenziell / ausstehende Log-Wiedergabe abgelehnt |
| **QCOW / QCOW2** (v1–v3) | Ja (deflate) | — | Backing-File, verschlüsselt und zstd abgelehnt |
| **VMDK** (`KDMV` sparse / streamOptimized / flat) | Ja | — | Multi-Extent, Parent und Pfad-Traversal abgelehnt |
| **VDI** (fest / dynamisch) | Ja | — | Blockkarte in reinem Rust |
| **DMG** (Apple UDIF) | Ja (raw, zero, zlib, LZFSE) | — | Verschlüsselt, ADC, bzip2 und LZMA abgelehnt |

## Installation und Schnellstart

Laden Sie das Archiv für Ihr System von der [Release-Seite](https://github.com/ziozzang/necrofs/releases) herunter, prüfen Sie `SHA256SUMS` und entpacken Sie die einzelne statische Binärdatei.

| System | Archiv |
|---|---|
| Linux, Intel oder AMD | `necrofs-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM | `necrofs-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple Silicon | `necrofs-VERSION-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `necrofs-VERSION-x86_64-apple-darwin.tar.gz` |
| Windows, Intel oder AMD | `necrofs-VERSION-x86_64-pc-windows-msvc.zip` |

Die Binärdateien sind unsigniert: unter macOS `xattr -d com.apple.quarantine necrofs` ausführen; unter Windows „Weitere Informationen“ → „Trotzdem ausführen“ wählen. Zum Kompilieren aus dem Quelltext (Rust 1.100+ und ein C-Compiler): `cargo build --release`.

Aktualisierung über GitHub Releases (vor dem Ersetzen gegen `SHA256SUMS` geprüft):

```sh
necrofs update --check   # nur prüfen
necrofs update           # herunterladen, SHA-256 prüfen und Binärdatei ersetzen
```

Interaktive CLI-Aufrufe führen einmal täglich im Hintergrund eine stille Versionsprüfung durch (offline, in Pipes, mit `--agent`, in der TUI oder mit `NECROFS_NO_UPDATE_CHECK=1` deaktiviert).

### Schnellstart: Zwei-Spalten-Oberfläche (TUI)

Das Lesen physischer Laufwerke erfordert Administratorrechte (`sudo` unter Linux/macOS, „Als Administrator ausführen“ unter Windows). Für Abbilddateien sind keine erforderlich.

```sh
sudo ./necrofs                       # Zwei-Spalten-Oberfläche öffnen und Laufwerk wählen
./necrofs tui --source disk.img      # Datenträgerabbild oder Forensik-Container direkt öffnen
./necrofs --lang de                  # Oberfläche direkt auf Deutsch starten
```

1. **Ziel wählen** (links: Laufwerke/Abbilder, rechts: Partitionen und Dateisystembereiche). **`p`** öffnet den Partitionseditor (**`s`** für Größenänderung, **`f`** zum Formatieren), **`h`** den S.M.A.R.T.-Zustand, **`k`**/`R` die Integritätsprüfung/Reparatur, **`g`** den Imaging- und Klon-Assistenten, **`U`** zum Entsperren von LUKS/BitLocker (maskierte Eingabe), **`D`** für den Abbild-Vergleich und **`A`** für OS-Artefakte.
2. **Scannen** (`F2`): Schnellscan (nur Journal), Vollscan (Journal + Waisentabellen + freier Speicher) oder gezielte Dateisuche (`--only`).
3. **Prüfen & Kopieren**: `F3` zeigt Text-/Hex-Vorschau; **`i`** schaltet Forensik-Spalten um (Entropie, MIME, Flags, SHA-1/MD5); `F4` filtert nach Art (`AKT`/`ENTF`/`VOR`), Status, Anomalie-Flags und MACB-Daten; `F6` zeigt Löschzeitachse und Beweise; Leertaste markiert Dateien; **`P`** kopiert eine Host-Datei nach FAT16/32, exFAT, Ext2/3/4, NTFS oder HFS+/HFSX (schreibgeschützt bestätigt).
4. **Retten** (`F5`): schreibt markierte Dateien auf ein separates Laufwerk (`files/`, `files_partial/`, `manifest.json`).

`F1` zeigt alle Tasten (jede F-Taste besitzt eine Buchstabentaste und `Esc`+Ziffer). Die Oberfläche unterstützt 8 Sprachen (`--lang en|ko|zh|ja|fr|de|pt|es` überschreiben, **`L`** wechselt reihum und zeigt den aktiven Sprachnamen); Berichte und extrahierte Dateien bleiben in jeder Sprache identisch.

| Ziel wählen | Zeitachse und Beweise |
|---|---|
| ![Laufwerke und ihre Bereiche](docs/images/target.png) | ![Löschreihenfolge und Verlauf einer Datei](docs/images/timeline.png) |

## Modus 1 — Schreibgeschützte Rettung und Dateikopie ohne Mount

Alle Befehle in diesem Modus öffnen `--source` strikt mit **`O_RDONLY`**. Identisches Verhalten auf physischen Laufwerken (`/dev/sdb`, `/dev/rdisk4`, `\\.\PhysicalDrive1`), rohen `.img`, VM-Containern, `.E01` und `.aff4`.

```sh
# Laufwerke, Partitionen und Dateisystemsignaturen finden (auch ohne Partitionstabelle)
necrofs devices                                                   # --usb nur für USB-Geräte
necrofs devices --source /dev/sdb                                 # listet Partitionen, fs und container_info
necrofs inspect --source /dev/sdb --partition 2 --live-tree --json

# Schnelle gezielte Rettung (aktiv + gelöscht, ohne Gesamt-Hash und Carving; --catalog optional)
necrofs scan --only '*.docx' --source disk.img --partition 1
necrofs dump --only /work/report.pdf --source disk.img --partition 1 --target /other-disk/selected

# Journal-Schnellscan (Sekunden) vs. Vollscan (fortsetzbar nach Abbruch/Trennung, Exit 23)
necrofs scan --quick --source disk.img --partition 1
necrofs scan --source disk.img --partition 1 --catalog /other-disk/case.sqlite
necrofs filter --source disk.img --catalog /other-disk/case.sqlite --filter kind:deleted
necrofs dump --source disk.img --catalog /other-disk/case.sqlite --target /other-disk/recovered

# Direkter Archivexport (Dateien, manifest.json, recovery.log und SHA256SUMS — keine losen Dateien)
necrofs dump --source disk.img --archive /other-disk/quarantine.tar.zst   # auch .tar.gz, .tar

# Vorabprüfung, Agentenplan und Linux-Ext4-Abbild-/Blockexport
necrofs doctor --source disk.img --target /other-disk/recovered
necrofs --agent plan --source disk.img --target /other-disk/recovered
necrofs dump --source disk.img --target restored.img --target-kind image --dry-run
```

- **Einheitliches Lebenszyklus-Vokabular**: `LIVE` (`engine:live`, `status:LIVE`), `DELETED` und `PREV_VERSION` erscheinen nebeneinander. Intakte Dateien gelangen in `files/`, unvollständige oder ungeprüfte in `files_partial/`; Status, Bytebereiche und SHA-256 jeder Datei stehen in `manifest.json`.
- **Ehrliche Angaben je Dateisystem**:
  - **Ext2/3/4**: JBD2-Journal wird im Speicher wiedergegeben (`VERIFIED` bei übereinstimmenden Blöcken, Größen und Belegungen); Waisentabellen und Freispeicher-Carving ergänzen (Standardlimit 4.096 Dateien / 1 GiB, anpassbar mit `--max-inferred-files` / `--max-inferred-bytes`).
  - **XFS (v4 / v5 CRC32C)**: Allocation-Group-B+trees (`IABT`/`FIBT`), v2/v3-Inodes, Local/Extent/BMAP-Forks, v2/v3-Verzeichnisse, xattrs und kreisförmiges Log (`0xFEEDBABA`); schreibgeschütztes `check` lehnt Reparatur ab (`XFS_REPAIR_UNSUPPORTED`).
  - **Btrfs (Einzelgerät)**: Superblock-Spiegel (64 KiB / 64 MiB / 256 GiB), CoW-B-Trees, Chunk-/Stripe-Mapping, Snapshots/Subvolumes, verwaiste Blätter sowie Inline/zlib/LZO/zstd-Extents; fehlende Geräte, RAID5/6/10 und ungeprüfte Prüfsummen werden ehrlich gemeldet (`BTRFS_REPAIR_UNSUPPORTED`).
  - **F2FS**: duale Prüfpunkte (`CP_UMOUNT_FLAG`, `CP_ERROR_FLAG`, `CP_FSCK_FLAG`), NAT/SIT-Bitmaps, Node-/Inline-/Direct-/Indirect-Layouts, Waisenscan und `fscrypt`-Warnung (`F2FS_ENCRYPTED`); Reparatur abgelehnt (`F2FS_REPAIR_UNSUPPORTED`).
  - **OpenZFS**: Einzel-vdev-/Spiegel-vdev-Labels (L0–L3), XDR-`nvlist`, Uberblock-Ring, Snapshots und Prüfpunkte, MicroZAP/FatZAP, SA- und Legacy-Znode-MACB-Zeitstempel, Fletcher-4/SHA-256 und LZ4/gzip/zstd; Reparatur abgelehnt (`ZFS_REPAIR_UNSUPPORTED`).
  - **ISO 9660 (Joliet / Rock Ridge), UDF 2.60 & SquashFS v4.0**: schreibgeschützte optische und komprimierte Volumes (nur aktive Dateien; SquashFS gzip/LZ4/zstd); Reparatur abgelehnt (`READONLY_FS_REPAIR_UNSUPPORTED`).
  - **FAT12/16/32 & exFAT**: kein Journal und kein Löschzeitpunkt, daher nie `VERIFIED` (`RECORDED_RUN` oder `HEURISTIC` mit `reused_by`). Vergleicht automatisch FAT1/FAT2 und den exFAT-Backup-Bootbereich.
  - **HFS+ / HFSX**: Allocation File, Catalog/Extents-Overflow-B-Trees, UTF-16BE-Namen (NFD→NFC unter Linux/Windows), Ressourcen-Forks, Hardlinks und vollständiges Ringjournal (`VERIFIED` falls intakt und unbelegt).
  - **APFS (unverschlüsselt)**: Fletcher-64-geprüfte `NXSB`/`APSB`, Klone (`CLONED_EXTENT`), `decmpfs` (zlib/LZVN/LZFSE) und drei ehrliche Stufen: `SNAPSHOT` (`engine:snapshot`), `CHECKPOINT` (`engine:checkpoint`) und `MAPPED_ORPHAN` (`engine:orphan`). Verschlüsseltes APFS meldet `ENCRYPTED_APFS`.
  - **NTFS**: `$MFT` (inkl. fragmentierter `$MFT` und `$MFTMirr`), USA-Fixups, `$ATTRIBUTE_LIST`, UTF-16LE-Namen, Sparse-Bereiche, reines Rust-LZNT1, benannte ADS (`file:stream`), `$UsnJrnl:$J` (V2/V3)-Löschzeiten und `$LogFile`-Header. Stufen: `MFT_RESIDENT`, `RECORDED_RUN`, `HEURISTIC`, `PARTIAL`, `TRIMMED_SUSPECT`. BitLocker/EFS werden ohne Raten gemeldet.

## Modus 2 — Forensik und Integritätsprüfung

### S.M.A.R.T.-Zustand und Hardware-Identität vor der Rettung (`necrofs smart`)

Liest NVMe/ATA-Gesundheitsdaten direkt ohne `smartctl` (strikt nur lesen, 0 Bytes geschrieben, in `--agent` erlaubt):

```sh
necrofs devices --smart                                  # S.M.A.R.T.-Zusammenfassung an physische Laufwerke hängen
necrofs smart --source /dev/nvme0n1 --json               # NVMe Identify + Log Page 0x02 / ATA via SAT-4
necrofs smart --source disk.img --json                   # ehrliches NOT_A_PHYSICAL_DISK
```

Markiert ausfallgefährdete Laufwerke als `CRITICAL_IMAGING_RECOMMENDED` und rät zum sofortigen Erstellen eines Abbilds vor dem Scan.

### Integrierter plattformübergreifender Prüfer (`necrofs check`)

Prüft GPT/MBR-Partitionstabellen und alle 12 Dateisystemfamilien standardmäßig schreibgeschützt (auch innerhalb virtueller und forensischer Container):

```sh
necrofs check --source disk.E01 --json                                 # nur lesen (0 Bytes geschrieben)
necrofs check --source disk.img --partition 1 --repair --dry-run       # sichere Reparaturen vorab anzeigen
necrofs check --source disk.img --repair --out-image repaired.img      # hält --source O_RDONLY
```

Selektives `--repair` behebt sichere Fehler (Backup-Superblock/-Boot/-GPT wiederherstellen, FAT1→FAT2 abgleichen, Prüfsummen/FSInfo neu berechnen, saubere verwaiste Bitmaps freigeben). Querverknüpfte Blöcke, unsaubere Journale/NTFS-`$LogFile`, defekte B-Trees und APFS (`APFS_REPAIR_UNSUPPORTED`) werden abgelehnt, mit Hinweis zuerst `dump` schreibgeschützt und danach OS-Werkzeuge (`fsck`/`chkdsk`/`diskutil`) zu nutzen.

### Multi-Hash, MACB-Filter, Anomalieerkennung, Grep und Bodyfile

Jedes `scan`, `filter` und `dump` berechnet in einem Durchgang **SHA-256, SHA-1, MD5**, **Shannon-Entropie** und **MIME-Typ** aus magischen Bytes ohne zusätzliche Lesezugriffe:

```sh
# Hashset-IOC-Abgleich und Ausschluss bekannter guter Dateien
necrofs scan --source case.E01 --hashset iocs.txt --exclude-hashset nsrl.txt --json

# Streaming-Inhaltssuche (optional Groß-/Kleinschreibung ignorieren)
necrofs scan --source disk.img --grep "password" --grep-ignore-case --json

# MACB- + atime-Filter und Anomalie-Flags (TIMESTOMP_SUSPECT, HIGH_ENTROPY_MISMATCH, EXT_MIME_MISMATCH)
necrofs filter --source disk.img --filter "created>=1700000000" --filter "atime>=1700000000"
necrofs filter --source disk.img --filter "flag:TIMESTOMP_SUSPECT"
necrofs filter --source disk.img --filter "flag:EXT_MIME_MISMATCH" --filter "mime:image/*"

# Sleuth-Kit-Bodyfile (11 Felder) und MACB-CSV-Zeitachsen
necrofs timeline --source case.E01 --format bodyfile > bodyfile.txt
necrofs timeline --source case.E01 --format csv > timeline.csv
```

### Forensische Sicherung und Imaging (`necrofs image`)

```sh
# Rohsicherung mit Bad-Sector-Karte und Fortsetzen
necrofs image create --source /dev/sdb --out /other-disk/backup.img --map /other-disk/backup.map.json --resume

# Echtzeit-Streaming-Kompression zstd/gzip + Teilen (erfasst raw_sha256 und compressed_sha256)
necrofs image create --source /dev/sdb --out /other-disk/backup.img.zst --compress zst --split 4GiB

# Smart-Imaging im Norton-Ghost-Stil (überspringt freien Speicher sauberer Dateisysteme)
necrofs image create --source /dev/sdb --out /other-disk/used.img --used-only

# Mehrteiliges E01-(EWF-v1)-Forensikabbild mit Fallmetadaten
necrofs image create --source /dev/sdb --format e01 --split 2GiB --out /other-disk/case01.E01 \
  --case-number 2026-01 --evidence-number EV-01 --examiner "Alice" --description "USB-Stick"

# AFF4-v1.0-ZIP64-Forensikabbild (stored, deflate, snappy oder lz4)
necrofs image create --source /dev/sdb --format aff4 --compression lz4 --out /other-disk/case01.aff4

# Roh- oder Container-Abbild auf ausgehängtes Nicht-Systemziel zurückschreiben (SHA-256-Rückleseprüfung aktiv)
necrofs image write --source /other-disk/case01.E01 --target /dev/sdc --dry-run

# Direktes Smart-Klonen von Platte/Partition (Auto-Erweitern, sicheres Auto-Verkleinern, GPT-GUID-Erneuerung)
necrofs clone --source old.img --target new.img --smart --auto-expand --new-uuids --dry-run
necrofs clone --source big.img --target small.img --smart --auto-shrink --dry-run

# Roh-/komprimiertes Abbild direkt nach stdout streamen (kein lokaler Zwischenspeicher; --meta speichert JSON)
necrofs image create --source /dev/sdb --out - --compress zst --meta /other-disk/backup.json > backup.img.zst
```

### Vergleich, OS-Artefakte, Carving, YARA-lite, Berichte, Entsperren & HTTP-Server

Alle folgenden Operationen sind strikt schreibgeschützt (0 Bytes geschrieben; in `--agent` erlaubt):

```sh
# Zwei Abbilder über alle 12 Dateisystemfamilien vergleichen (Ransomware-Hinweise & optional --blocks)
necrofs diff --before before.img --after after.img --blocks --block-size 4096 --json

# OS-Artefakte extrahieren (gelöschte SQLite-Zeilen, .lnk, .pf, .evtx, Registry, Zone.Identifier, quarantine)
necrofs artifacts --source disk.img --partition 1 --kind all --json

# Universelles Carving unzugeordneten Speichers (14+ Formate; überspringt belegte Blöcke bei sauberer Bitmap)
necrofs carve --source disk.img --partition 1 --types pdf,png,jpg,zip,sqlite --out /other-disk/carved

# Abhängigkeitsfreie YARA-lite-Regelprüfung über alle 12 Dateisystemfamilien
necrofs scan --source disk.img --rules ioc.yar --filter flag:YARA_MATCH --json

# Eigenständiger Offline-HTML-/Markdown-Bericht (nur Inline-CSS, ohne CDN/JS/Schriftarten)
necrofs report --source after.img --before before.img --out case.html --rules ioc.yar --include-artifacts --include-check --include-smart

# Verschlüsselte/gestapelte Volumes nur mit eigenen Schlüsseln lesen (LUKS1/2, BitLocker, LVM2, mdadm RAID0/1/5)
necrofs scan --source luks.img --passphrase-file key.txt
necrofs scan --source bitlocker.img --recovery-key-file recovery48.txt
necrofs scan --source raid0.img --member raid1.img

# Datenträger/Abbild/Container schreibgeschützt über HTTP/1.1-Byte-Ranges bereitstellen (Schreiben: 405)
necrofs serve --source disk.img --bind 127.0.0.1:8787 --token-file serve.token

# Mit Auth-Headern direkt auf entfernte HTTP/HTTPS-Byte-Range-Abbilder zugreifen
necrofs devices --source http://127.0.0.1:8787/disk.img --http-token-file serve.token
necrofs artifacts --source http://127.0.0.1:8787/disk.img --partition 1 --kind sqlite --http-header "X-Case-Id: 42" --json
```

### v1.2.0 Visuelle Sektorkarte, Metadaten-Editor, TUI-Rettung und erweiterte Interop

- **Visuelle 2D-Sektorkarte & Hex+ASCII-Inspektor (`necrofs map`, TUI `M`)**: schreibgeschützte Übersicht im Norton-Disk-Doctor-Stil (`Bad > Metadata > Journal > Deleted > Used > Free`), Zoom, Rettungs-Mapfile-Overlay und annotierter 16-Byte-Hex+ASCII-Dump (`--agent` erlaubt).
- **Metadaten-Editor ohne Einhängen (`necrofs meta show|set`, TUI `E`)**: bearbeitet Labels, UUIDs/Seriennummern, GPT/MBR-IDs und Dirty-Flags für Ext2/3/4, FAT16/32, exFAT, NTFS, HFS+/HFSX, XFS v4/v5 sowie GPT/MBR inklusive Prüfsummen und Backups. Standardmäßig Trockenlauf, `--shadow-overlay`/`--out-image`, direkte Schreibvorgänge nur mit Bestätigungs-Flags und `NFOVL001`-Backup (`kernel_notified: false`).
- **TUI-Workflows (8 Sprachen)**: Mehrpass-Rettungsassistent (`g`), `F5`-Export direkt in ein neu formatiertes GPT-`.img` (FAT32/exFAT/Ext4/NTFS), schnelle Zielsuche `O` (CLI `scan --stop-after <COUNT>`), schreibgeschützte Boot-Prüfung `B` und scrollbare Menüs für kleine Terminals.
- **Erweiterte OS-Tool-Interoperabilität**: ISO 9660 (`xorriso` Joliet/Rock Ridge inkl. Korrektur geteilter LBAs bei leeren Dateien), SquashFS v4, UDF, macOS APFS (`hdiutil` UDRW/UDZO, Korrekturen `0xD8`/`OMAP_VAL_DELETED`/`xp_desc_blocks`) und OpenZFS (überspringbar).

### v1.1.0 Tiefenrettung, Bad-Sector-Imaging, Boot-Reparatur und Shadow-Overlay

- **Copy-on-Write Shadow-Overlay (`NFOVL001`)**: `--shadow-overlay <PATH>` bei `check --repair`, `part`, `fs put|mkdir|rm` und `boot repair` hält `--source` strikt `O_RDONLY`; `--overlay <PATH>` bietet Vorschau in allen Lesebefehlen (inkl. `boot check`). `necrofs overlay inspect|apply|rollback` startet im Trockenlauf mit `.nfovlbak`-Rollback-Sicherung und Fingerabdruckprüfung (`OVERLAY_SOURCE_MISMATCH`).
- **Dateisystembewusstes Bad-Sector-Rettungsimaging (`necrofs image rescue`)**: `ddrescue`-kompatibles Mapfile (`--resume`, 0 erneute Lesevorgänge), Metadaten-/Live-Dateien zuerst und 4-Phasen-Kopierer.
- **Mountfreie Boot-Diagnose & -Reparatur (`necrofs boot check|repair`)**: UEFI-ESP-PE, Windows-BCD-`regf`-GUID/MBR, Linux-`systemd-boot`/GRUB/`/etc/fstab`-UUID/PARTUUID und MBR-Flags; standardmäßig Trockenlauf, `.nfpart`-Backup, `--out-image`/`--shadow-overlay`, nur Disk-Schreibzugriff (`kernel_notified: false`).
- **Backup-Header-Fallback, Rollback & fragmentiertes Carving**: Backup-VBR (FAT32/exFAT/NTFS), alternativer HFS+/HFSX-Header, XFS-AG1-Superblock, Btrfs-`super_roots[4]`-Rollback, F2FS-Doppel-Checkpoint-Fallback sowie `necrofs carve --fragmented` (PNG, SQLite, JPEG).
- **NTFS-Großverzeichnis-B-Tree-Schreiben**: `$INDEX_ALLOCATION`-Beförderung, Splits ab Höhe ≥ 2 und Rebalancing bei `fs rm` (85-Dateien-`mkntfs`-Stresstest).
- **Live-Streaming-Scan & Geschwindigkeits-Sparkline**: Die TUI erlaubt Browsen, Vorschau und Export während des Scans (Auto-Pause beim Dump) mit unterer Leiste (`▁▂▃▄▅▆▇█`, MiB/s, Blockposition/-größe, Laufzeit/ETA, `z` Pause / `Z` Stopp, 8 Sprachen). CLI `scan --stream` liefert NDJSON mit inkrementellen SQLite-WAL-Commits.

## Als Rust-Bibliothek verwenden

Deaktivieren Sie die Standard-Features (`cli`, `tui`, `update`), um die kompakte Kern-Engine ohne `clap`, `crossterm`, `unicode-width` oder `ureq` einzubetten:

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
// Offline-S.M.A.R.T.-Dekodierung: decode_nvme_smart(&log_page_512, Some(&identify_4096))?;
```

Verfügbare Feature-Flags: `cli` (`dep:clap`), `tui` (`cli`, `dep:crossterm`, `dep:unicode-width`), `update` (`dep:ureq`); `default = ["cli", "tui", "update"]`. Öffentliche Fassadenmodule: `disk`, `scan` (`catalog`, `filters`), `extract` (`filters`, `verify`), `check`, `forensics`, `smart`, `part`, `part_resize`, `image`, `diff`, `artifacts`, sowie `BlockReader`, `Error` und `Result`.

## Aus C oder Python verwenden (`ffi/`, `python/`)

Das Workspace-Mitglied `ffi/` (`necrofs-ffi`) kapselt die schreibgeschützte Bibliothek in einer kleinen C-ABI: Jede Funktion akzeptiert einen Quellpfad plus ein optionales JSON-Optionsobjekt und liefert ein JSON-Dokument. `cargo build --release -p necrofs-ffi` erzeugt `libnecrofs_ffi.so` / `.dylib` / `necrofs_ffi.dll` sowie die statische `libnecrofs_ffi.a` / `necrofs_ffi.lib` unter `target/release/`. Der handgeschriebene Header [`ffi/include/necrofs.h`](ffi/include/necrofs.h) regelt den Besitz: Ergebnisse werden mit `necrofs_string_free` freigegeben, `necrofs_last_error()` liefert den letzten Fehler des Threads als `{"code", "message"}`, und keine Rust-Panik überschreitet die Grenze. Exportiert werden nur Leseoperationen (`probe`, `scan`, `extract` auf separates Medium, `check`, `smart_decode`, `hash_file`).

```c
#include "necrofs.h"
char *json = necrofs_scan("disk.img", "{\"partition\":1,\"filters\":[\"kind:deleted\"]}");
if (json) { puts(json); necrofs_string_free(json); } else { puts(necrofs_last_error()); }
```

Das Python-Paket [`python/necrofs`](python/README.md) lädt die dynamische Bibliothek per `ctypes` (aus `$NECROFS_LIB` oder dem Paketordner), gibt normale Dictionaries zurück und wirft bei Fehlern `necrofs.NecrofsError`:

```python
import necrofs  # PYTHONPATH=python NECROFS_LIB=target/release/libnecrofs_ffi.so
report = necrofs.scan("disk.img", partition=1, only=["*.pdf"])
result = necrofs.extract("disk.img", "/mnt/other/recovered", partition=1, only=["*.pdf"])
assert result["verify_failures"] == 0  # jede Datei zurückgelesen und per SHA-256 geprüft
```

`cargo test -p necrofs-ffi` (oder `cargo test --workspace`) führt die Rust-C-ABI-Tests aus, linkt ein C-Smoke-Programm gegen die statische Bibliothek mit `cc` und startet `python/tests` mit pytest oder unittest auf synthetischen FAT32- und Ext4-Abbildern.

## Modus 3 — Partitionswerkzeug (`necrofs part` & TUI `p`)

Verwalten Sie GPT/MBR-Partitionstabellen und ändern Sie Partitions- und Dateisystemgrößen offline auf rohen Laufwerken oder `.img`-Dateien per CLI (`necrofs part ...`) oder TUI (**`p`** auf der Zielansicht, **`s`** für Größenänderung).

```sh
# Nur lesende Inspektion, Signaturrettung und Dry-Run-Vorschau (0 Bytes geschrieben)
necrofs part list --source copy.img
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part recover --source copy.img --dry-run
necrofs part repair --source copy.img --dry-run

# Offline-Größenänderung von Partition + Dateisystem (--out-image hält --source O_RDONLY)
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part resize --source copy.img --partition 1 --size max --dry-run

# Partitionsformatierung in reinem Rust (FAT16/32, exFAT, Ext4, NTFS; standardmäßig dry-run)
necrofs part format --source copy.img --partition 1 --fs ext4 --label DATA --dry-run

# Sicherung und bytegenaues Zurückspielen (.nfpart mit SHA-256-Prüfung)
necrofs part backup --source copy.img --out table.nfpart
necrofs part restore-backup --source copy.img --backup table.nfpart --dry-run
```

- Unterbefehle: `list`, `init`, `add`, `delete`, `edit`, `grow`, `resize`, `format`, `repair`, `recover`, `backup`, `restore-backup`.
- **Sichere Reihenfolge & nur Plattenzugriff**: Verkleinern verschiebt Enddaten und synchronisiert das Dateisystem **vor** dem Kürzen der Partition; Vergrößern dehnt zuerst die Grenze und synchronisiert **vor** dem Erweitern des Dateisystems. Geschrieben wird ausschließlich in Datenträger-/Abbildsektoren (`sync_all()`, `kernel_notified: false` — kein `BLKPG`, `BLKRRPART` oder `IOCTL_DISK_UPDATE_PROPERTIES`). Für das Betriebssystem neu anstecken oder `partprobe` ausführen.
- Automatisches `.nfpart`-Backup vor Schreibvorgängen (außer `--no-backup`). Lehnt Container (`READONLY_CONTAINER`), unsaubere Dateisysteme (`DIRTY_FILESYSTEM`), Platzmangel (`INSUFFICIENT_SPACE`), Überlappungen (`OVERLAPPING_PARTITION`), verschlüsselte Volumes (`ENCRYPTED_FILESYSTEM`) und APFS (`APFS_RESIZE_UNSUPPORTED`) ab.

## Modus 4 — Ausdrücklich schreibgeschützte Bestätigungsbefehle

Jeder normale Prüf- und Rettungsbefehl bleibt strikt `O_RDONLY`. Alle Befehle, die Bytes verändern können, erfordern ausdrückliche Bestätigungsschranken:

```sh
# Dateikopie, Ordnererstellung und Löschen ohne Mount (FAT16/32, exFAT, Ext2/3/4, NTFS, HFS+/HFSX)
necrofs fs put --source disk.img --file report.txt --dest /report.txt --dry-run
necrofs fs mkdir --source disk.img --path /notes --out-image updated.img
necrofs fs rm --source disk.img --path /old.txt --dry-run

# Selektives Nullen passender Dateidaten, Metadaten und Journaleinträge
necrofs wipe --source copy.img --match "secret.txt" --dry-run
necrofs wipe --source copy.img --match "secret.txt" --out-image sanitized.img
necrofs wipe --source copy.img --match "secret.txt" --clear-journal --allow-write --i-understand-this-erases
```

### Einheitliche Sicherheitsschranken

| Befehl | Standardmodus | Kopiermodus (hält `--source` `O_RDONLY`) | Bestätigung Vor-Ort-Schreiben | `--agent` Vor-Ort-Schreiben | Gemountet / Systemlaufwerk | Container |
|---|---|---|---|---|---|---|
| `smart` / `devices --smart` | Nur lesen (0 B) | — | — | Erlaubt (nur lesen) | Leseabfrage | Meldet `NOT_A_PHYSICAL_DISK` |
| `diff` / `artifacts` / `carve` / `report` | Nur lesen (0 B) | — | — | Erlaubt (nur lesen) | RO-Mount sicher | Erlaubt (nur lesen, inkl. HTTP) |
| `serve` | Nur lesen HTTP/1.1 (`405` bei Schreiben) | — | — | Erlaubt (nur lesen) | RO-Mount sicher | Nur lesend bereitgestellt; extern erfordert Auth oder `--allow-unauthenticated` |
| `check` (ohne `--repair`) | Nur lesen (0 B) | — | — | Erlaubt (nur lesen) | Warnung bei RO-Mount | Erlaubt (nur lesen, inkl. HTTP) |
| `check --repair` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <EXAKTE_QUELLE>` | Abgelehnt (Exit 22, `HUMAN_REQUIRED`) | Abgelehnt (Exit 22) | Abgelehnt (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `fs put/mkdir/rm` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <EXAKTE_QUELLE>` | Abgelehnt (Exit 22, `HUMAN_REQUIRED`) | Abgelehnt (Exit 22) | Abgelehnt (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `part` (ändernd) / `resize` | `--dry-run` (0 B) | `--out-image NEW_FILE` (`resize`) | `--allow-write` + `--i-understand-this-erases <EXAKTE_QUELLE>` | Abgelehnt (Exit 22, `HUMAN_REQUIRED`) | Abgelehnt (Exit 22) | Abgelehnt (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `wipe` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases` | Abgelehnt (Exit 22, `HUMAN_REQUIRED`) | Abgelehnt (Exit 22) | Abgelehnt (nur roh; entfernt Exit 22) |
| `image write` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases` | Abgelehnt (Exit 22, `HUMAN_REQUIRED`) | Ziel abgelehnt (Exit 22) | Nur lesend als Quelle entpackt |
| `clone` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases <EXAKTES_ZIEL>` | Abgelehnt (Exit 22, `HUMAN_REQUIRED`) | Ziel abgelehnt (Exit 22) | Quelle entpackt; Ziel abgelehnt (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |

## Ehrliche Grenzen

- Überschriebene Daten oder durch SSD-TRIM gelöschte Daten können nicht gerettet werden. Logisches Nullen (`wipe`) auf SSD/NVMe/USB-Flash garantiert wegen FTL-Wear-Leveling keine physische Löschung (`SSD_WEAR_LEVELING_CAVEAT`).
- Verschlüsselte Volumes lassen sich ohne Benutzer-Passphrase, Masterschlüssel oder 48-stelligen BitLocker-Wiederherstellungsschlüssel nicht entsperren (`UNLOCK_FAILED`, Exit 20). Älteres BitLocker AES-CBC/Elephant, reine TPM-Volumes ohne Wiederherstellungsschutz, EFS, FileVault und hardwaregebundenes Apple-Silicon-APFS werden nicht unterstützt.
- LVM2-Thin-Pools, RAID6/10, verschlüsselte oder Multi-vdev-ZFS-RAID-Z-Pools (`ZFS_ENCRYPTED`, `ZFS_MISSING_VDEV`) sowie Dateisysteme außerhalb der 12 unterstützten Familien (Ext2/3/4, XFS, Btrfs, F2FS, OpenZFS, ISO 9660, UDF 2.60, SquashFS v4.0, FAT12/16/32, exFAT, NTFS, HFS+/HFSX und unverschlüsseltem APFS) werden nicht gelesen. Entfernte HTTP/HTTPS-Quellen sind strikt schreibgeschützt (`REMOTE_SOURCE_READONLY`, Exit 22) und unterstützen noch kein Entsperren über Volume-Manager.
- EWF v2 (`.Ex01`, `EWF_V2_UNSUPPORTED`), verschlüsseltes AFF4 (`AFF4_ENCRYPTED`), differenzielle/Backing-File-/verschlüsselte VM-Container sowie zstd-QCOW2 werden nicht gelesen.
- Keine Vor-Ort-Reparatur, Größenänderung, Mount-freies Schreiben oder selektives Löschen auf APFS; XFS, Btrfs, F2FS, OpenZFS, ISO 9660, UDF und SquashFS v4 sind streng schreibgeschützt (`XFS_REPAIR_UNSUPPORTED`, `BTRFS_REPAIR_UNSUPPORTED`, `F2FS_REPAIR_UNSUPPORTED`, `ZFS_REPAIR_UNSUPPORTED`, `READONLY_FS_REPAIR_UNSUPPORTED`); `fs`-Schreibzugriffe decken FAT16/32, exFAT, Ext2/3/4, NTFS und HFS+/HFSX ab (APFS und FAT12 liefern `FS_WRITE_UNSUPPORTED`; BitLocker liefert `BITLOCKER_ENCRYPTED`).
- Einzelgeräte-Btrfs rekonstruiert kein RAID5/6/10 oder fehlende Laufwerke (`BTRFS_RAID_UNSUPPORTED`, `BTRFS_MISSING_DEVICE`); F2FS entschlüsselt kein `fscrypt` (`F2FS_ENCRYPTED`); USB-Bridges ohne Pass-Through liefern `SMART_UNSUPPORTED_BY_BRIDGE`.
- Vollständige NTFS-`$LogFile`-Redo/Undo-Wiedergabe ist nicht öffentlich dokumentiert und wird nicht versucht; FAT/exFAT-Dateien sind nie `VERIFIED` und haben keine Löschzeitstempel.
- Der Export in ein neues Ext-Abbild oder Blockgerät (`dump --target-kind image|block`) benötigt Linux `mke2fs`/`debugfs` (Ordner- und `--archive`-Export laufen auf allen Systemen).
- **Testumfang**:
  - **Echte OS-Werkzeug-Interoperabilität geprüft** (`tests/os_interop.rs`, CI-Job `interop` unter Ubuntu & macOS, ohne Mount / `/dev` / `sudo`): Ext2/3/4 (`e2fsprogs`), FAT16/32 (`dosfstools`), exFAT (`exfatprogs`), NTFS (`ntfs-3g`), XFS (`xfsprogs`), Btrfs (`btrfs-progs`), F2FS (`f2fs-tools`), VHD/VHDX/QCOW2/VMDK (`qemu-utils`), macOS HFS+ & `UDRW`/`UDZO`/`ULFO`-DMG (`hdiutil`) sowie `part format` geprüft mit `fsck.vfat`/`fsck.exfat`/`e2fsck`/`ntfsfix`.
  - **Nur spezifikationsbasierte synthetische Abbilder**: OpenZFS, ISO 9660, UDF 2.60 und SquashFS v4.0 (noch nicht gegen `zpool`, `genisoimage`, `mkudffs` oder `mksquashfs`), physische S.M.A.R.T.-Abfragen, verschlüsselte/gestapelte Volumes (`lvm2`/`mdadm`/`cryptsetup`/BitLocker), physische USB/NVMe/SATA-Laufwerke sowie natives Windows `chkdsk`. Arbeiten Sie möglichst immer auf einer Abbildkopie.

## Dokumentationskarte

| Dokument | Zweck |
|---|---|
| [SPEC.md](docs/SPEC.md) · [한국어](docs/SPEC.ko.md) | Vollständige Funktions-, Schema-, Container- und Sicherheitsspezifikation |
| [ONDISK.md](docs/ONDISK.md) · [한국어](docs/ONDISK.ko.md) | On-Disk-Strukturverzeichnis (Ext, XFS, Btrfs, F2FS, FAT/exFAT, HFS+/HFSX, APFS, NTFS, VM- & E01/AFF4-Container, GPT/MBR/`.nfpart`) |
| [DECISIONS.md](docs/DECISIONS.md) · [한국어](docs/DECISIONS.ko.md) | Chronologische Architekturentscheidungen (`D1`–`D165`) |
| [TESTING.md](docs/TESTING.md) · [한국어](docs/TESTING.ko.md) | Teststrategie, Fixtures und Prüfreihen |
| [PLATFORMS.md](docs/PLATFORMS.md) · [한국어](docs/PLATFORMS.ko.md) | Linux-, macOS- und Windows-Interna und Geräteprüfmatrix |
| [PROGRESS.md](docs/PROGRESS.md) · [한국어](docs/PROGRESS.ko.md) | Schrittweise Prüfnachweise und Testprotokolle |
| [CHANGELOG.md](CHANGELOG.md) | Versionsverlauf (`0.2.0`–`1.2.0`) |
| [docs/agent/](docs/agent/workflow.md) · [한국어](docs/agent/workflow.ko.md) | Eingebettetes Handbuch (`necrofs agent-guide`): Ablauf, Sicherheit, Exit-Codes, Filter, Engines, Ausgaben, Grenzen, Fehlerbehebung |
| [docs/design/necrofs-v0.2-review.md](docs/design/necrofs-v0.2-review.md) · [한국어](docs/design/necrofs-v0.2-review.ko.md) | Historisches v0.2-Designreview (zur Nachvollziehbarkeit erhalten) |
| [AGENTS.md](AGENTS.md) · [한국어](AGENTS.ko.md) | Leitfaden für Mitwirkende |

SQLite wird direkt einkompiliert (`rusqlite` bundled), sodass zum Bauen nur Rust und ein C-Compiler benötigt werden. `cargo test --test portable` prüft den portablen Ablauf auf jedem OS; die vollständige Linux-Suite (`cargo test`) nutzt zusätzlich Python 3.11+, zstd und e2fsprogs.

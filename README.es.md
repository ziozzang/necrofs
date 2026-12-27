# necrofs

[English](README.md) · [한국어](README.ko.md) · [简体中文](README.zh.md) · [日本語](README.ja.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt.md) · **Español**

Herramienta multiplataforma y sin montaje para recuperación de disco, análisis forense, inspección de salud S.M.A.R.T., creación de imágenes y clonación inteligente, comparación de dos imágenes, extracción de artefactos del sistema operativo, tallado universal de espacio no asignado, reglas YARA-lite, informes HTML/Markdown sin conexión, desbloqueo de volúmenes cifrados (con claves del usuario), comprobación de integridad, formateo de particiones en Rust puro y servidor HTTP de evidencias de solo lectura — como un único binario estático, una biblioteca Rust incrustable **y** enlaces para C y Python. necrofs lee discos físicos, archivos `.img` sin formato, contenedores de disco virtual (`.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`), imágenes forenses (`.E01`, `.aff4`) y URL remotas HTTP/HTTPS por rango de bytes directamente y **en solo lectura por defecto** — sin necesidad de montar nada en el kernel en Linux, macOS ni Windows.

![Archivos eliminados a la izquierda, carpeta de recuperación a la derecha](docs/images/files.png)

> **Primero: deje de usar el disco.** Cada escritura puede sobrescribir para siempre los datos eliminados. Desmonte la unidad y guarde los archivos recuperados en otro disco.

## ¿Afectado por ransomware o por un fallo de disco?

Desconecte la unidad, **no** arranque ni monte el disco afectado e inspecciónelo estrictamente en solo lectura desde otro equipo.

- **Recupere originales eliminados antes de que desaparezcan**: muchas familias de ransomware crean copias cifradas en archivos nuevos y eliminan los originales, o dejan intactas instantáneas y rastros del diario previos al incidente. Leer bytes sin procesar sin montar permite a necrofs recuperar originales eliminados desde los **diarios JBD2 de Ext3/Ext4**, **instantáneas y puntos de control APFS**, **diarios circulares HFS+**, **`$MFT` / `$UsnJrnl` de NTFS** y **entradas de directorio FAT/exFAT** — antes de que el arranque o montaje reproduzca el diario.
- **Rescate entre sistemas operativos sin montaje**: extraiga archivos activos y eliminados de discos que no arrancan, memorias USB externas, discos de máquinas virtuales y contenedores forenses de Linux Ext, macOS HFS+/APFS (con composición automática Hangul NFD→NFC en Linux y Windows), Windows NTFS y FAT/exFAT desde cualquier sistema.
- **Un único binario estático y biblioteca Rust para todo el incidente**: compruebe primero la salud S.M.A.R.T. (`necrofs smart` / `devices --smart`); cree imágenes de unidades defectuosas en bruto (`--used-only`, `.zst`/`.gz`, división opcional), E01 o AFF4; realice clonación directa inteligente (`necrofs clone`); clasifique con multi-hash/IOC, cronologías MACB y bodyfiles Sleuth Kit; verifique la integridad; redimensione o recupere particiones; y ejecute escrituras sin montaje o borrado selectivo con ceros solo con autorización explícita.

## Matriz de capacidades

### Sistemas de archivos (12 familias)

| Sistema de archivos | Análisis y recuperación (solo lectura) | Copia de archivos activos | `--only` selectivo | `check` (solo lectura) | `check --repair` | `part resize` | `part format` | `fs put/mkdir/rm` | `wipe` |
|---|---|---|---|---|---|---|---|---|---|
| **Ext2 / Ext3 / Ext4** | Sí (`VERIFIED` vía JBD2) | Sí | Sí | Sí | Reparación segura selectiva | Sí (ampliar y reducir) | Ext4 | Sí | Sí (incl. JBD2) |
| **XFS (v4 / v5 CRC32C)** | Sí (`RECORDED_RUN` / `HEURISTIC` vía AGI/log) | Sí | Sí | Sí | Rechazado (`XFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **Btrfs (un solo dispositivo)** | Sí (instantáneas, huérfanos, zlib/LZO/zstd) | Sí | Sí | Sí | Rechazado (`BTRFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **F2FS** | Sí (dobles checkpoints, NAT/SIT, huérfanos) | Sí | Sí | Sí | Rechazado (`F2FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **OpenZFS (vdev único / espejo)** | Sí (instantáneas, checkpoints, LZ4/gzip/zstd) | Sí | Sí | Sí | Rechazado (`ZFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **ISO 9660 (Joliet / Rock Ridge)** | Sí (archivos activos) | Sí | Sí | Sí | Rechazado (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **UDF 2.60** | Sí (archivos activos) | Sí | Sí | Sí | Rechazado (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **SquashFS v4.0 (gzip/LZ4/zstd)** | Sí (archivos activos) | Sí | Sí | Sí | Rechazado (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **FAT12 / FAT16 / FAT32** | Sí (`RECORDED_RUN` / `HEURISTIC`) | Sí | Sí | Sí | Reparación segura selectiva | FAT16/32 (ampliar y reducir) | FAT16/32 | FAT16/32 | Sí |
| **exFAT** | Sí (`RECORDED_RUN` / `HEURISTIC`) | Sí | Sí | Sí | Reparación segura selectiva | Sí (ampliar y reducir) | Sí | Sí | Sí |
| **NTFS** | Sí (`MFT_RESIDENT` / `RECORDED_RUN` / `HEURISTIC`) | Sí | Sí | Sí | Reparación segura selectiva | Sí (ampliar y reducir) | Sí | Sí | Sí (incl. `$UsnJrnl`) |
| **HFS+ / HFSX** | Sí (`VERIFIED` vía diario) | Sí | Sí | Sí | Reparación segura selectiva | Sí (ampliar y reducir) | — | Sí | Sí (incl. diario) |
| **APFS (sin cifrar)** | Sí (`SNAPSHOT` / `CHECKPOINT` / `MAPPED_ORPHAN`) | Sí | Sí | Sí | Rechazado (`APFS_REPAIR_UNSUPPORTED`) | Rechazado (`APFS_RESIZE_UNSUPPORTED`) | — | Rechazado (`FS_WRITE_UNSUPPORTED`) | Rechazado (`APFS_COW_UNSUPPORTED`) |

### Contenedores de disco e imágenes forenses

Autodetectados estrictamente por bytes mágicos (nunca solo por extensión). Sin código GPL y cero bibliotecas externas adicionales en tiempo de ejecución.

| Contenedor | Entrada transparente (solo lectura) | Salida `image create` | Notas |
|---|---|---|---|
| **Raw** (`.img`, `.dd`) | Sí | Sí (`--compress none\|zst\|gzip`, `--split`) | Reintentos en sectores dañados, reanudación (sin comprimir ni dividir) |
| **E01 / EWF v1** (`.E01`, `.E02`…) | Sí (simple y multisegmento) | Sí (deflate, `--split`/`--segment-size` opcionales) | Metadatos de caso/evidencia/examinador, MD5 + SHA-1 + SHA-256; EWF v2 rechazado (`EWF_V2_UNSUPPORTED`) |
| **AFF4 v1.0** (`.aff4`, ZIP64) | Sí (ImageStream y `aff4:Map`) | Sí (`--compression stored\|deflate\|snappy\|lz4`) | Detección estricta de `information.turtle`; cifrado rechazado (`AFF4_ENCRYPTED`) |
| **VHD** (fijo / dinámico) | Sí | — | Diferencial rechazado |
| **VHDX** (fijo / dinámico) | Sí (validado por CRC-32C) | — | Diferencial / reproducción pendiente rechazados |
| **QCOW / QCOW2** (v1–v3) | Sí (deflate) | — | Backing file, cifrado y zstd rechazados |
| **VMDK** (`KDMV` sparse / streamOptimized / flat) | Sí | — | Multi-extent, padre y recorrido de rutas rechazados |
| **VDI** (fijo / dinámico) | Sí | — | Mapa de bloques en Rust puro |
| **DMG** (Apple UDIF) | Sí (raw, zero, zlib, LZFSE) | — | Cifrado, ADC, bzip2 y LZMA rechazados |

## Instalación e inicio rápido

Descargue el paquete de su plataforma desde la [página de versiones](https://github.com/ziozzang/necrofs/releases), verifique `SHA256SUMS` y extraiga el único binario estático.

| Sistema | Archivo |
|---|---|
| Linux, Intel o AMD | `necrofs-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM | `necrofs-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple Silicon | `necrofs-VERSION-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `necrofs-VERSION-x86_64-apple-darwin.tar.gz` |
| Windows, Intel o AMD | `necrofs-VERSION-x86_64-pc-windows-msvc.zip` |

Los binarios no están firmados: en macOS ejecute `xattr -d com.apple.quarantine necrofs`; en Windows elija «Más información» → «Ejecutar de todas formas». Para compilar desde el código fuente (Rust 1.100+ y compilador C): `cargo build --release`.

Manténgalo actualizado mediante GitHub Releases (verificado contra `SHA256SUMS` antes de reemplazar):

```sh
necrofs update --check   # solo comprobar
necrofs update           # descargar, comprobar SHA-256 y reemplazar el binario
```

Las ejecuciones interactivas de CLI hacen una comprobación diaria silenciosa en segundo plano (desactivada sin conexión, en tuberías, `--agent`, TUI o con `NECROFS_NO_UPDATE_CHECK=1`).

### Inicio rápido en la interfaz de dos paneles (TUI)

Leer discos físicos requiere privilegios de administrador (`sudo` en Linux/macOS, «Ejecutar como administrador» en Windows). Los archivos de imagen no requieren ninguno.

```sh
sudo ./necrofs                       # abrir la pantalla de dos paneles y elegir un disco
./necrofs tui --source disk.img      # abrir directamente una imagen o contenedor forense
./necrofs --lang es                  # iniciar directamente en español
```

1. **Elegir objetivo** (izquierda: discos/imágenes, derecha: particiones y áreas). Pulse **`p`** para abrir el editor de particiones (**`s`** para redimensionar, **`f`** para formatear), **`h`** para la salud S.M.A.R.T., **`k`**/`R` para comprobar o reparar integridad, **`g`** para el asistente de imagen y clonación, **`U`** para desbloquear LUKS/BitLocker (entrada oculta), **`D`** para comparar imágenes o **`A`** para ver artefactos del SO.
2. **Analizar** (`F2`): Rápido (solo diario), Completo (diario + mapas huérfanos + espacio libre) o Búsqueda selectiva (`--only`).
3. **Inspeccionar y copiar**: `F3` muestra vista previa texto/hex; **`i`** alterna columnas forenses (entropía, MIME, marcas, SHA-1/MD5); `F4` filtra por tipo (`VIVO`/`ELIM`/`ANT`), estado, anomalías y fechas MACB; `F6` muestra cronología y pruebas; Espacio marca archivos; **`P`** copia un archivo local a FAT16/32, exFAT, Ext2/3/4, NTFS o HFS+/HFSX (protegido por confirmación).
4. **Recuperar** (`F5`): escribe los archivos marcados en otro disco (`files/`, `files_partial/`, `manifest.json`).

Pulse `F1` para ver todas las teclas (cada tecla F tiene atajo de letra y `Esc`+dígito). La interfaz admite 8 idiomas (`--lang en|ko|zh|ja|fr|de|pt|es` lo reemplazan, **`L`** alterna y muestra el idioma activo); los informes y archivos extraídos son idénticos en todos los idiomas.

| Elegir objetivo | Cronología y pruebas |
|---|---|
| ![Discos y sus áreas](docs/images/target.png) | ![Eliminaciones ordenadas e historial de un archivo](docs/images/timeline.png) |

## Modo 1 — Recuperación en solo lectura y copia sin montaje

Todos los comandos de este modo abren `--source` estrictamente en **`O_RDONLY`**. Funciona igual en discos físicos (`/dev/sdb`, `/dev/rdisk4`, `\\.\PhysicalDrive1`), `.img` sin formato, contenedores VM, `.E01` y `.aff4`.

```sh
# Descubrir discos, particiones y firmas (incluso sin tabla de particiones)
necrofs devices                                                   # añada --usb solo para USB
necrofs devices --source /dev/sdb                                 # lista particiones, fs y container_info
necrofs inspect --source /dev/sdb --partition 2 --live-tree --json

# Rescate selectivo rápido (activos + eliminados, omite hash completo y espacio libre; --catalog opcional)
necrofs scan --only '*.docx' --source disk.img --partition 1
necrofs dump --only /work/report.pdf --source disk.img --partition 1 --target /other-disk/selected

# Análisis rápido de diario (segundos) frente a completo (reanudable si se interrumpe, salida 23)
necrofs scan --quick --source disk.img --partition 1
necrofs scan --source disk.img --partition 1 --catalog /other-disk/case.sqlite
necrofs filter --source disk.img --catalog /other-disk/case.sqlite --filter kind:deleted
necrofs dump --source disk.img --catalog /other-disk/case.sqlite --target /other-disk/recovered

# Exportación directa en archivo único (archivos, manifest.json, recovery.log y SHA256SUMS — sin archivos sueltos)
necrofs dump --source disk.img --archive /other-disk/quarantine.tar.zst   # también .tar.gz, .tar

# Comprobación previa, plan de agente y exportación de imagen/bloque Ext4 en Linux
necrofs doctor --source disk.img --target /other-disk/recovered
necrofs --agent plan --source disk.img --target /other-disk/recovered
necrofs dump --source disk.img --target restored.img --target-kind image --dry-run
```

- **Vocabulario unificado del ciclo de vida**: `LIVE` (`engine:live`, `status:LIVE`), `DELETED` y `PREV_VERSION` aparecen juntos. Los archivos intactos van a `files/`, los parciales o sin verificar a `files_partial/`, y el estado, rangos y SHA-256 figuran en `manifest.json`.
- **Honestidad por sistema de archivos**:
  - **Ext2/3/4**: el diario JBD2 se reproduce en memoria (`VERIFIED` si bloques, tamaño y asignación coinciden); mapas huérfanos y carving completan huecos (límite predeterminado: 4.096 archivos / 1 GiB, ajustable con `--max-inferred-files` / `--max-inferred-bytes`).
  - **XFS (v4 / v5 CRC32C)**: B+trees de grupos de asignación (`IABT`/`FIBT`), inodos v2/v3, forks local/extent/BMAP, directorios v2/v3, xattrs y registro circular (`0xFEEDBABA`); `check` en solo lectura rechaza reparar (`XFS_REPAIR_UNSUPPORTED`).
  - **Btrfs (un solo dispositivo)**: espejos de superbloque (64 KiB / 64 MiB / 256 GiB), B-trees CoW, mapeo chunk/stripe, instantáneas/subvolúmenes, hojas huérfanas y extents inline/zlib/LZO/zstd; avisa de dispositivos faltantes, RAID5/6/10 y sumas sin verificar (`BTRFS_REPAIR_UNSUPPORTED`).
  - **F2FS**: dobles checkpoints (`CP_UMOUNT_FLAG`, `CP_ERROR_FLAG`, `CP_FSCK_FLAG`), mapas de bits NAT/SIT, diseños node/inline/direct/indirect, búsqueda huérfana y aviso `fscrypt` (`F2FS_ENCRYPTED`); reparación rechazada (`F2FS_REPAIR_UNSUPPORTED`).
  - **OpenZFS**: etiquetas vdev de vdev único / espejo (L0–L3), `nvlist` XDR, anillo uberblock, instantáneas y checkpoints, MicroZAP/FatZAP, fechas MACB SA y znode heredado, Fletcher-4/SHA-256 y LZ4/gzip/zstd; reparación rechazada (`ZFS_REPAIR_UNSUPPORTED`).
  - **ISO 9660 (Joliet / Rock Ridge), UDF 2.60 y SquashFS v4.0**: volúmenes ópticos y comprimidos de solo lectura (solo archivos activos; SquashFS gzip/LZ4/zstd); reparación rechazada (`READONLY_FS_REPAIR_UNSUPPORTED`).
  - **FAT12/16/32 y exFAT**: sin diario ni fecha de borrado, por lo que nunca son `VERIFIED` (`RECORDED_RUN` o `HEURISTIC` con `reused_by`). Compara automáticamente FAT1/FAT2 y la región de arranque de respaldo exFAT.
  - **HFS+ / HFSX**: Allocation File, B-trees Catalog/Extents Overflow, nombres UTF-16BE (NFD→NFC en Linux/Windows), bifurcaciones de recursos, enlaces duros y diario circular completo (`VERIFIED` si está intacto y libre).
  - **APFS (sin cifrar)**: `NXSB`/`APSB` verificados con Fletcher-64, clones (`CLONED_EXTENT`), `decmpfs` (zlib/LZVN/LZFSE) y tres niveles honestos: `SNAPSHOT` (`engine:snapshot`), `CHECKPOINT` (`engine:checkpoint`) y `MAPPED_ORPHAN` (`engine:orphan`). APFS cifrado se informa con `ENCRYPTED_APFS`.
  - **NTFS**: `$MFT` (incl. `$MFT` fragmentada y `$MFTMirr`), fixups USA, `$ATTRIBUTE_LIST`, nombres UTF-16LE, rangos dispersos, LZNT1 en Rust puro, ADS con nombre (`file:stream`), fechas de borrado `$UsnJrnl:$J` (V2/V3) y cabeceras `$LogFile`. Niveles: `MFT_RESIDENT`, `RECORDED_RUN`, `HEURISTIC`, `PARTIAL`, `TRIMMED_SUSPECT`. BitLocker/EFS se informan sin suponer.

## Modo 2 — Forense avanzada y comprobación de integridad

### Salud S.M.A.R.T. previa e identidad de hardware (`necrofs smart`)

Lee directamente la salud de unidades NVMe/ATA sin invocar `smartctl` (solo lectura, 0 bytes escritos, permitido con `--agent`):

```sh
necrofs devices --smart                                  # añade resumen S.M.A.R.T. a los discos físicos
necrofs smart --source /dev/nvme0n1 --json               # NVMe Identify + Log Page 0x02 / ATA vía SAT-4
necrofs smart --source disk.img --json                   # informa honestamente NOT_A_PHYSICAL_DISK
```

Marca unidades defectuosas como `CRITICAL_IMAGING_RECOMMENDED` y aconseja crear una imagen de inmediato antes de analizar.

### Comprobador multiplataforma integrado (`necrofs check`)

Inspecciona tablas GPT/MBR y las 12 familias de sistemas de archivos en solo lectura por defecto (incluido dentro de contenedores virtuales y forenses):

```sh
necrofs check --source disk.E01 --json                                 # solo lectura (0 bytes escritos)
necrofs check --source disk.img --partition 1 --repair --dry-run       # vista previa de reparaciones seguras
necrofs check --source disk.img --repair --out-image repaired.img      # mantiene --source O_RDONLY
```

La opción `--repair` aplica correcciones seguras (restauración de superbloque/arranque/GPT de respaldo, sincronización FAT1→FAT2, recálculo de suma/FSInfo, recuperación de bitmaps huérfanos limpios). Bloques cruzados, diarios sucios/`$LogFile` NTFS, B-trees rotas y APFS (`APFS_REPAIR_UNSUPPORTED`) se rechazan con indicación de ejecutar primero `dump` en solo lectura y luego `fsck`/`chkdsk`/`diskutil`.

### Multi-hash, filtros MACB, detección de anomalías, grep y bodyfile

Cada `scan`, `filter` y `dump` calcula en una sola pasada **SHA-256, SHA-1, MD5**, **entropía de Shannon** y **tipo MIME** por bytes mágicos sin lecturas extra:

```sh
# Coincidencia IOC por lista de hashes y exclusión de lista blanca
necrofs scan --source case.E01 --hashset iocs.txt --exclude-hashset nsrl.txt --json

# Búsqueda de contenido en flujo (sin distinguir mayúsculas opcional)
necrofs scan --source disk.img --grep "password" --grep-ignore-case --json

# Filtros MACB + atime y marcas de anomalía (TIMESTOMP_SUSPECT, HIGH_ENTROPY_MISMATCH, EXT_MIME_MISMATCH)
necrofs filter --source disk.img --filter "created>=1700000000" --filter "atime>=1700000000"
necrofs filter --source disk.img --filter "flag:TIMESTOMP_SUSPECT"
necrofs filter --source disk.img --filter "flag:EXT_MIME_MISMATCH" --filter "mime:image/*"

# Bodyfile mactime Sleuth Kit de 11 campos y cronologías CSV MACB
necrofs timeline --source case.E01 --format bodyfile > bodyfile.txt
necrofs timeline --source case.E01 --format csv > timeline.csv
```

### Adquisición forense e imágenes (`necrofs image`)

```sh
# Respaldo en bruto con mapa de sectores dañados y reanudación
necrofs image create --source /dev/sdb --out /other-disk/backup.img --map /other-disk/backup.map.json --resume

# Compresión en flujo zstd o gzip + división (registra raw_sha256 y compressed_sha256)
necrofs image create --source /dev/sdb --out /other-disk/backup.img.zst --compress zst --split 4GiB

# Imagen inteligente estilo Norton Ghost (omite bloques libres en volúmenes limpios admitidos)
necrofs image create --source /dev/sdb --out /other-disk/used.img --used-only

# Imagen forense E01 (EWF v1) multisegmento con metadatos del caso
necrofs image create --source /dev/sdb --format e01 --split 2GiB --out /other-disk/case01.E01 \
  --case-number 2026-01 --evidence-number EV-01 --examiner "Alice" --description "Memoria USB"

# Imagen forense AFF4 v1.0 ZIP64 (stored, deflate, snappy o lz4)
necrofs image create --source /dev/sdb --format aff4 --compression lz4 --out /other-disk/case01.aff4

# Restaurar imagen en bruto o contenedor a un destino desmontado no sistema (relectura SHA-256 por defecto)
necrofs image write --source /other-disk/case01.E01 --target /dev/sdc --dry-run

# Clonación directa inteligente de disco/partición (autoexpandir, autoreducir seguro, nuevos GUID GPT)
necrofs clone --source old.img --target new.img --smart --auto-expand --new-uuids --dry-run
necrofs clone --source big.img --target small.img --smart --auto-shrink --dry-run

# Enviar imagen en bruto/comprimida directamente a stdout (sin espacio temporal; --meta guarda JSON)
necrofs image create --source /dev/sdb --out - --compress zst --meta /other-disk/backup.json > backup.img.zst
```

### Comparación, artefactos OS, tallado, YARA-lite, informes, desbloqueo y servidor HTTP

Todas las operaciones siguientes son estrictamente en solo lectura (0 bytes escritos; permitidas en `--agent`):

```sh
# Comparar dos imágenes en las 12 familias (detecta indicios de ransomware y --blocks opcional)
necrofs diff --before before.img --after after.img --blocks --block-size 4096 --json

# Extraer artefactos del SO (filas SQLite eliminadas, .lnk, .pf, .evtx, Registro, Zone.Identifier, quarantine)
necrofs artifacts --source disk.img --partition 1 --kind all --json

# Tallado universal de espacio no asignado (14+ formatos; omite bloques asignados con bitmap limpio)
necrofs carve --source disk.img --partition 1 --types pdf,png,jpg,zip,sqlite --out /other-disk/carved

# Reglas YARA-lite sin dependencias externas en las 12 familias de sistemas de archivos
necrofs scan --source disk.img --rules ioc.yar --filter flag:YARA_MATCH --json

# Informe forense sin conexión HTML o Markdown en un solo archivo (CSS en línea, cero CDN/JS/fuentes)
necrofs report --source after.img --before before.img --out case.html --rules ioc.yar --include-artifacts --include-check --include-smart

# Leer volúmenes cifrados/apilados solo con claves del usuario (LUKS1/2, BitLocker, LVM2, mdadm RAID0/1/5)
necrofs scan --source luks.img --passphrase-file key.txt
necrofs scan --source bitlocker.img --recovery-key-file recovery48.txt
necrofs scan --source raid0.img --member raid1.img

# Servir disco/imagen/contenedor en solo lectura vía HTTP/1.1 byte ranges (escrituras devuelven 405)
necrofs serve --source disk.img --bind 127.0.0.1:8787 --token-file serve.token

# Inspeccionar o recuperar desde imagen remota HTTP/HTTPS con cabeceras de autenticación
necrofs devices --source http://127.0.0.1:8787/disk.img --http-token-file serve.token
necrofs artifacts --source http://127.0.0.1:8787/disk.img --partition 1 --kind sqlite --http-header "X-Case-Id: 42" --json
```

### v1.2.0 Mapa visual de sectores, editor de metadatos, flujos TUI e interop ampliada

- **Mapa visual 2D de sectores e inspector Hex+ASCII (`necrofs map`, TUI `M`)**: vista de solo lectura estilo Norton Disk Doctor (`Bad > Metadata > Journal > Deleted > Used > Free`), zoom, superposición de mapfile de rescate y volcado Hex+ASCII anotado (permitido en `--agent`).
- **Editor de metadatos sin montaje (`necrofs meta show|set`, TUI `E`)**: edita etiquetas, UUIDs/series, IDs GPT/MBR y banderas dirty en Ext2/3/4, FAT16/32, exFAT, NTFS, HFS+/HFSX, XFS v4/v5 y GPT/MBR preservando sumas de verificación y respaldos. Simulación por defecto, `--shadow-overlay`/`--out-image`, escritura directa protegida por flags humanas y copia `NFOVL001` (`kernel_notified: false`).
- **Flujos TUI (8 idiomas)**: asistente de rescate multipasada (`g`), exportación `F5` directa a nueva imagen GPT `.img` (FAT32/exFAT/Ext4/NTFS), búsqueda rápida `O` (CLI `scan --stop-after <COUNT>`), diagnóstico de arranque `B` de solo lectura y menús desplazables para terminales compactas.
- **Interoperabilidad OS ampliada**: ISO 9660 (`xorriso` Joliet/Rock Ridge, corrección de archivos vacíos con LBA compartido), SquashFS v4, UDF, macOS APFS (`hdiutil` UDRW/UDZO, correcciones `0xD8`/`OMAP_VAL_DELETED`/`xp_desc_blocks`) y OpenZFS (omitido de forma segura si falta).

### v1.1.0 Recuperación profunda, rescate, reparación de arranque y overlay shadow

- **Overlay Copy-on-Write shadow (`NFOVL001`)**: `--shadow-overlay <PATH>` en `check --repair`, `part`, `fs put|mkdir|rm` y `boot repair` mantiene `--source` en `O_RDONLY`; `--overlay <PATH>` previsualiza en todos los comandos de lectura (incluido `boot check`). `necrofs overlay inspect|apply|rollback` opera en simulación por defecto con copia reversible `.nfovlbak` y validación de huella (`OVERLAY_SOURCE_MISMATCH`).
- **Imagen de rescate multipasada (`necrofs image rescue`)**: mapfile compatible con `ddrescue` (`--resume`, 0 relecturas), prioridad a metadatos y archivos vivos y copiador de 4 fases.
- **Diagnóstico y reparación de arranque sin montaje (`necrofs boot check|repair`)**: UEFI ESP PE, colmenas Windows BCD `regf` GUID/MBR, Linux `systemd-boot`/GRUB/`/etc/fstab` UUID/PARTUUID y banderas MBR; simulación por defecto, copia `.nfpart`, `--out-image`/`--shadow-overlay`, escritura solo en disco (`kernel_notified: false`).
- **Fallback de cabeceras de respaldo, rollback y carving fragmentado**: VBR de respaldo FAT32/exFAT/NTFS, cabecera alternativa HFS+/HFSX, superbloque AG1 XFS, rollback Btrfs `super_roots[4]`, doble checkpoint F2FS y `necrofs carve --fragmented` (PNG, SQLite, JPEG).
- **Escritura B-tree en directorios grandes NTFS**: promoción `$INDEX_ALLOCATION`, divisiones de altura ≥ 2 y rebalanceo en `fs rm` (verificado con 85 archivos `mkntfs`).
- **Escaneo en streaming en vivo y sparkline**: la TUI permite navegar, previsualizar y exportar durante el escaneo (pausa automática al recuperar) con barra inferior `▁▂▃▄▅▆▇█`, MiB/s, posición/tamaño de bloque, tiempo/ETA y `z` pausa / `Z` detener (8 idiomas). CLI `scan --stream` emite NDJSON con commits SQLite WAL.

## Usar como biblioteca Rust

Desactive las características predeterminadas (`cli`, `tui`, `update`) para incrustar el núcleo ligero sin `clap`, `crossterm`, `unicode-width` ni `ureq`:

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
// Decodificación S.M.A.R.T. sin conexión: decode_nvme_smart(&log_page_512, Some(&identify_4096))?;
```

Indicadores disponibles: `cli` (`dep:clap`), `tui` (`cli`, `dep:crossterm`, `dep:unicode-width`), `update` (`dep:ureq`); `default = ["cli", "tui", "update"]`. Módulos públicos: `disk`, `scan` (`catalog`, `filters`), `extract` (`filters`, `verify`), `check`, `forensics`, `smart`, `part`, `part_resize`, `image`, `diff`, `artifacts`, además de `BlockReader`, `Error` y `Result`.

## Usar desde C o Python (`ffi/`, `python/`)

El miembro `ffi/` (`necrofs-ffi`) expone la biblioteca en solo lectura mediante una pequeña ABI en C: cada función acepta una ruta de origen y un objeto JSON opcional y devuelve un documento JSON. `cargo build --release -p necrofs-ffi` genera `libnecrofs_ffi.so` / `.dylib` / `necrofs_ffi.dll` y la biblioteca estática `libnecrofs_ffi.a` / `necrofs_ffi.lib` en `target/release/`. El encabezado [`ffi/include/necrofs.h`](ffi/include/necrofs.h) documenta la propiedad: libere resultados con `necrofs_string_free`, `necrofs_last_error()` describe el último error del hilo como `{"code", "message"}` y ningún pánico Rust cruza la frontera. Solo se exportan operaciones de solo lectura (`probe`, `scan`, `extract` a almacenamiento separado, `check`, `smart_decode`, `hash_file`).

```c
#include "necrofs.h"
char *json = necrofs_scan("disk.img", "{\"partition\":1,\"filters\":[\"kind:deleted\"]}");
if (json) { puts(json); necrofs_string_free(json); } else { puts(necrofs_last_error()); }
```

El paquete de Python [`python/necrofs`](python/README.md) carga la biblioteca compartida con `ctypes` (`$NECROFS_LIB` o la carpeta del paquete), devuelve diccionarios simples y lanza `necrofs.NecrofsError` ante errores:

```python
import necrofs  # PYTHONPATH=python NECROFS_LIB=target/release/libnecrofs_ffi.so
report = necrofs.scan("disk.img", partition=1, only=["*.pdf"])
result = necrofs.extract("disk.img", "/mnt/other/recovered", partition=1, only=["*.pdf"])
assert result["verify_failures"] == 0  # cada archivo releído y verificado con SHA-256
```

`cargo test -p necrofs-ffi` (o `cargo test --workspace`) ejecuta las pruebas Rust C-ABI, enlaza un programa C de prueba con `cc` y corre `python/tests` con pytest o unittest sobre imágenes sintéticas FAT32 y Ext4.

## Modo 3 — Herramienta de particiones (`necrofs part` y TUI `p`)

Gestione tablas GPT/MBR y redimensione particiones y sistemas de archivos sin conexión en discos o archivos `.img` sin formato desde la CLI (`necrofs part ...`) o la TUI (**`p`** en la pantalla objetivo, **`s`** para redimensionar).

```sh
# Inspección en solo lectura, recuperación de firmas y vista previa dry-run (0 bytes escritos)
necrofs part list --source copy.img
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part recover --source copy.img --dry-run
necrofs part repair --source copy.img --dry-run

# Redimensionado sin conexión partición + sistema (--out-image mantiene --source O_RDONLY)
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part resize --source copy.img --partition 1 --size max --dry-run

# Formateo de partición en Rust puro (FAT16/32, exFAT, Ext4, NTFS; dry-run por defecto)
necrofs part format --source copy.img --partition 1 --fs ext4 --label DATA --dry-run

# Respaldo y reversión exacta byte a byte (.nfpart con verificación SHA-256)
necrofs part backup --source copy.img --out table.nfpart
necrofs part restore-backup --source copy.img --backup table.nfpart --dry-run
```

- Subcomandos: `list`, `init`, `add`, `delete`, `edit`, `grow`, `resize`, `format`, `repair`, `recover`, `backup`, `restore-backup`.
- **Orden seguro y escritura solo en disco**: reducir reubica los datos finales y sincroniza el sistema **antes** de encoger la partición; ampliar expande el límite y sincroniza **antes** de agrandar el sistema. Escribe únicamente en sectores de disco/imagen (`sync_all()`, `kernel_notified: false` — sin `BLKPG`, `BLKRRPART` ni `IOCTL_DISK_UPDATE_PROPERTIES`). Reconecte o ejecute `partprobe` para que el SO reconozca el nuevo diseño.
- Respaldo `.nfpart` automático antes de escribir (salvo `--no-backup`). Rechaza contenedores (`READONLY_CONTAINER`), sistemas sucios (`DIRTY_FILESYSTEM`), espacio insuficiente (`INSUFFICIENT_SPACE`), solapamientos (`OVERLAPPING_PARTITION`), volúmenes cifrados (`ENCRYPTED_FILESYSTEM`) y APFS (`APFS_RESIZE_UNSUPPORTED`).

## Modo 4 — Operaciones protegidas explícitamente contra escritura

Todo comando normal de inspección y recuperación permanece estrictamente `O_RDONLY`. Todos los comandos capaces de modificar bytes requieren confirmaciones explícitas:

```sh
# Copia, creación de carpeta y borrado sin montaje (FAT16/32, exFAT, Ext2/3/4, NTFS, HFS+/HFSX)
necrofs fs put --source disk.img --file report.txt --dest /report.txt --dry-run
necrofs fs mkdir --source disk.img --path /notes --out-image updated.img
necrofs fs rm --source disk.img --path /old.txt --dry-run

# Borrado selectivo con ceros de datos, metadatos y registros de diario coincidentes
necrofs wipe --source copy.img --match "secret.txt" --dry-run
necrofs wipe --source copy.img --match "secret.txt" --out-image sanitized.img
necrofs wipe --source copy.img --match "secret.txt" --clear-journal --allow-write --i-understand-this-erases
```

### Controles de seguridad unificados

| Comando | Modo predeterminado | Modo copia (mantiene `--source` `O_RDONLY`) | Confirmación de escritura en sitio | Escritura `--agent` en sitio | Disco montado / sistema | Contenedores |
|---|---|---|---|---|---|---|
| `smart` / `devices --smart` | Solo lectura (0 B) | — | — | Permitido (solo lectura) | Consulta solo lectura | Informa `NOT_A_PHYSICAL_DISK` |
| `diff` / `artifacts` / `carve` / `report` | Solo lectura (0 B) | — | — | Permitido (solo lectura) | Montaje RO seguro | Permitido (solo lectura, incl. HTTP) |
| `serve` | Solo lectura HTTP/1.1 (`405` en escritura) | — | — | Permitido (solo lectura) | Montaje RO seguro | Servido en solo lectura; fuera de loopback exige auth o `--allow-unauthenticated` |
| `check` (sin `--repair`) | Solo lectura (0 B) | — | — | Permitido (solo lectura) | Avisa en montaje RO | Permitido (solo lectura, incl. HTTP) |
| `check --repair` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <ORIGEN_EXACTO>` | Rechazado (salida 22, `HUMAN_REQUIRED`) | Rechazado (salida 22) | Rechazado (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `fs put/mkdir/rm` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <ORIGEN_EXACTO>` | Rechazado (salida 22, `HUMAN_REQUIRED`) | Rechazado (salida 22) | Rechazado (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `part` (mutación) / `resize` | `--dry-run` (0 B) | `--out-image NEW_FILE` (`resize`) | `--allow-write` + `--i-understand-this-erases <ORIGEN_EXACTO>` | Rechazado (salida 22, `HUMAN_REQUIRED`) | Rechazado (salida 22) | Rechazado (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `wipe` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases` | Rechazado (salida 22, `HUMAN_REQUIRED`) | Rechazado (salida 22) | Rechazado (solo bruto; remoto salida 22) |
| `image write` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases` | Rechazado (salida 22, `HUMAN_REQUIRED`) | Destino rechazado (salida 22) | Desempaquetado solo lectura como origen |
| `clone` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases <DESTINO_EXACTO>` | Rechazado (salida 22, `HUMAN_REQUIRED`) | Destino rechazado (salida 22) | Origen desempaquetado; destino rechazado (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |

## Límites honestos

- No puede recuperar datos sobrescritos en sitio ni eliminados por SSD TRIM. El llenado lógico con ceros (`wipe`) en SSD/NVMe/USB flash no garantiza el borrado físico de las celdas debido al wear leveling FTL (`SSD_WEAR_LEVELING_CAVEAT`).
- No puede desbloquear volúmenes cifrados sin frase de paso, clave maestra o clave de recuperación BitLocker de 48 dígitos proporcionada por el usuario (`UNLOCK_FAILED`, salida 20). BitLocker heredado AES-CBC/Elephant, volúmenes solo TPM sin protector de recuperación, EFS, FileVault y APFS cifrado por hardware en Apple Silicon no son compatibles.
- No puede leer pools delgados LVM2, RAID6/10, pools ZFS cifrados o multi-vdev RAID-Z (`ZFS_ENCRYPTED`, `ZFS_MISSING_VDEV`) ni sistemas fuera de las 12 familias admitidas (Ext2/3/4, XFS, Btrfs, F2FS, OpenZFS, ISO 9660, UDF 2.60, SquashFS v4.0, FAT12/16/32, exFAT, NTFS, HFS+/HFSX y APFS sin cifrar). Las fuentes HTTP/HTTPS remotas son estrictamente solo lectura (`REMOTE_SOURCE_READONLY`, salida 22) y aún no aplican desbloqueo de gestores de volúmenes.
- No puede leer EWF v2 (`.Ex01`, `EWF_V2_UNSUPPORTED`), AFF4 cifrado (`AFF4_ENCRYPTED`), contenedores VM diferenciales/backing-file/cifrados ni QCOW2 zstd.
- No realiza reparación en sitio, redimensionado, escritura sin montaje ni borrado selectivo en APFS; XFS, Btrfs, F2FS, OpenZFS, ISO 9660, UDF y SquashFS v4 son solo lectura (`XFS_REPAIR_UNSUPPORTED`, `BTRFS_REPAIR_UNSUPPORTED`, `F2FS_REPAIR_UNSUPPORTED`, `ZFS_REPAIR_UNSUPPORTED`, `READONLY_FS_REPAIR_UNSUPPORTED`); las escrituras `fs` cubren FAT16/32, exFAT, Ext2/3/4, NTFS y HFS+/HFSX (APFS y FAT12 devuelven `FS_WRITE_UNSUPPORTED`; BitLocker devuelve `BITLOCKER_ENCRYPTED`).
- Btrfs de un solo dispositivo no reconstruye RAID5/6/10 ni dispositivos faltantes (`BTRFS_RAID_UNSUPPORTED`, `BTRFS_MISSING_DEVICE`); F2FS no descifra `fscrypt` (`F2FS_ENCRYPTED`); los puentes USB que bloquean pass-through S.M.A.R.T. devuelven `SMART_UNSUPPORTED_BY_BRIDGE`.
- La reproducción completa redo/undo de `$LogFile` NTFS no está documentada públicamente y no se intenta; los archivos FAT/exFAT nunca se marcan `VERIFIED` y carecen de marcas de tiempo de borrado.
- Exportar a una nueva imagen Ext o dispositivo de bloque (`dump --target-kind image|block`) requiere `mke2fs`/`debugfs` en Linux (las exportaciones de carpeta y `--archive` funcionan en todos los sistemas).
- **Alcance de pruebas**:
  - **Interoperabilidad real con herramientas del SO verificada** (`tests/os_interop.rs`, job CI `interop` Ubuntu & macOS, sin montaje / `/dev` / `sudo`): Ext2/3/4 (`e2fsprogs`), FAT16/32 (`dosfstools`), exFAT (`exfatprogs`), NTFS (`ntfs-3g`), XFS (`xfsprogs`), Btrfs (`btrfs-progs`), F2FS (`f2fs-tools`), VHD/VHDX/QCOW2/VMDK (`qemu-utils`), macOS HFS+ y DMG `UDRW`/`UDZO`/`ULFO` (`hdiutil`), y `part format` verificado con `fsck.vfat`/`fsck.exfat`/`e2fsck`/`ntfsfix`.
  - **Solo imágenes sintéticas según especificación**: OpenZFS, ISO 9660, UDF 2.60 y SquashFS v4.0 (aún no probados contra `zpool`, `genisoimage`, `mkudffs` ni `mksquashfs`), consultas físicas S.M.A.R.T., volúmenes cifrados/apilados (`lvm2`/`mdadm`/`cryptsetup`/BitLocker), discos físicos USB/NVMe/SATA y `chkdsk` nativo de Windows. Trabaje siempre sobre una copia de imagen cuando sea posible.

## Mapa de documentación

| Documento | Propósito |
|---|---|
| [SPEC.md](docs/SPEC.md) · [한국어](docs/SPEC.ko.md) | Especificación completa de funciones, esquemas, contenedores y seguridad |
| [ONDISK.md](docs/ONDISK.md) · [한국어](docs/ONDISK.ko.md) | Registro de formatos en disco (Ext, XFS, Btrfs, F2FS, FAT/exFAT, HFS+/HFSX, APFS, NTFS, contenedores VM & E01/AFF4, GPT/MBR/`.nfpart`) |
| [DECISIONS.md](docs/DECISIONS.md) · [한국어](docs/DECISIONS.ko.md) | Decisiones arquitectónicas secuenciales (`D1`–`D165`) |
| [TESTING.md](docs/TESTING.md) · [한국어](docs/TESTING.ko.md) | Estrategia de pruebas, fixtures y suites de verificación |
| [PLATFORMS.md](docs/PLATFORMS.md) · [한국어](docs/PLATFORMS.ko.md) | Detalles internos de Linux, macOS y Windows y matriz de dispositivos |
| [PROGRESS.md](docs/PROGRESS.md) · [한국어](docs/PROGRESS.ko.md) | Evidencia de verificación paso a paso y registros de prueba |
| [CHANGELOG.md](CHANGELOG.md) | Historial de versiones (`0.2.0`–`1.2.0`) |
| [docs/agent/](docs/agent/workflow.md) · [한국어](docs/agent/workflow.ko.md) | Manual integrado (`necrofs agent-guide`): flujo, seguridad, códigos de salida, filtros, motores, salidas, límites y resolución de problemas |
| [docs/design/necrofs-v0.2-review.md](docs/design/necrofs-v0.2-review.md) · [한국어](docs/design/necrofs-v0.2-review.ko.md) | Revisión histórica de diseño v0.2 (conservada como referencia) |
| [AGENTS.md](AGENTS.md) · [한국어](AGENTS.ko.md) | Guía para colaboradores del repositorio |

SQLite se compila internamente (`rusqlite` bundled), así que compilar solo requiere Rust y un compilador C. Ejecute `cargo test --test portable` para el flujo portátil en cualquier sistema; la suite Linux completa (`cargo test`) usa además Python 3.11+, zstd y e2fsprogs.

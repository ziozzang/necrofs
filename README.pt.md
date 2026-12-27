# necrofs

[English](README.md) · [한국어](README.ko.md) · [简体中文](README.zh.md) · [日本語](README.ja.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · **Português** · [Español](README.es.md)

Ferramenta multiplataforma, sem montagem, para recuperação de disco, análise forense, inspeção de saúde S.M.A.R.T., criação de imagens e clonagem inteligente, comparação de duas imagens, extração de artefatos de sistema operacional, escultura universal de espaço não alocado, regras YARA-lite, relatórios HTML/Markdown offline, desbloqueio de volumes criptografados (com chaves do usuário), verificação de integridade, formatação de partições em Rust puro e servidor HTTP de evidências somente leitura — como um único binário estático, uma biblioteca Rust incorporável **e** vínculos C/Python. O necrofs lê discos físicos, arquivos `.img` brutos, contêineres de disco virtual (`.vhd`, `.vhdx`, `.qcow2`, `.vmdk`, `.vdi`, `.dmg`), imagens forenses (`.E01`, `.aff4`) e URLs HTTP/HTTPS remotas por intervalo de bytes diretamente e **somente leitura por padrão** — sem precisar montar nada no kernel no Linux, macOS ou Windows.

![Arquivos excluídos à esquerda, pasta de recuperação à direita](docs/images/files.png)

> **Primeiro: pare de usar o disco.** Cada gravação pode sobrescrever permanentemente dados excluídos. Desmonte a unidade e salve os arquivos recuperados em outro disco.

## Atingido por ransomware ou falha de disco?

Desconecte a unidade, **não** inicialize nem monte o disco afetado e inspecione-o estritamente em somente leitura a partir de outro computador.

- **Recupere originais excluídos antes que desapareçam**: muitas famílias de ransomware gravam cópias criptografadas em novos arquivos e excluem os originais, ou deixam intactos snapshots e registros de journal anteriores ao incidente. Ler bytes brutos sem montagem permite que o necrofs recupere originais excluídos de **journals JBD2 Ext3/Ext4**, **snapshots e pontos de verificação APFS**, **journals circulares HFS+**, **`$MFT` / `$UsnJrnl` NTFS** e **entradas de diretório FAT/exFAT** — antes que a inicialização ou montagem reproduza o journal.
- **Resgate entre sistemas operacionais sem montagem**: extraia arquivos ativos e excluídos de discos que não inicializam, pendrives estrangeiros, discos de VM e contêineres forenses envolvendo Linux Ext, macOS HFS+/APFS (com composição automática Hangul NFD→NFC no Linux e Windows), Windows NTFS e FAT/exFAT de qualquer sistema.
- **Um único binário estático e biblioteca Rust para todo o fluxo de incidente**: verifique primeiro a saúde S.M.A.R.T. (`necrofs smart` / `devices --smart`); crie uma imagem de discos falhando em formato bruto (opcional `--used-only`, `.zst`/`.gz`, dividido), E01 ou AFF4; execute clonagem direta inteligente (`necrofs clone`); faça triagem com multi-hash/IOC, linhas do tempo MACB e bodyfiles Sleuth Kit; verifique a integridade; redimensione ou recupere partições; e execute gravações sem montagem ou zeragem seletiva somente com autorização explícita.

## Matriz de recursos

### Sistemas de arquivos (12 famílias)

| Sistema de arquivos | Varredura e recuperação (somente leitura) | Cópia de arquivos ativos | `--only` dirigido | `check` (somente leitura) | `check --repair` | `part resize` | `part format` | `fs put/mkdir/rm` | `wipe` |
|---|---|---|---|---|---|---|---|---|---|
| **Ext2 / Ext3 / Ext4** | Sim (`VERIFIED` via JBD2) | Sim | Sim | Sim | Reparo seguro seletivo | Sim (ampliar e reduzir) | Ext4 | Sim | Sim (incl. JBD2) |
| **XFS (v4 / v5 CRC32C)** | Sim (`RECORDED_RUN` / `HEURISTIC` via AGI/log) | Sim | Sim | Sim | Recusado (`XFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **Btrfs (dispositivo único)** | Sim (snapshots, órfãos, zlib/LZO/zstd) | Sim | Sim | Sim | Recusado (`BTRFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **F2FS** | Sim (pontos duplos, NAT/SIT, órfãos) | Sim | Sim | Sim | Recusado (`F2FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **OpenZFS (vdev único / espelho)** | Sim (snapshots, checkpoints, LZ4/gzip/zstd) | Sim | Sim | Sim | Recusado (`ZFS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **ISO 9660 (Joliet / Rock Ridge)** | Sim (arquivos ativos) | Sim | Sim | Sim | Recusado (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **UDF 2.60** | Sim (arquivos ativos) | Sim | Sim | Sim | Recusado (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **SquashFS v4.0 (gzip/LZ4/zstd)** | Sim (arquivos ativos) | Sim | Sim | Sim | Recusado (`READONLY_FS_REPAIR_UNSUPPORTED`) | — | — | — | — |
| **FAT12 / FAT16 / FAT32** | Sim (`RECORDED_RUN` / `HEURISTIC`) | Sim | Sim | Sim | Reparo seguro seletivo | FAT16/32 (ampliar e reduzir) | FAT16/32 | FAT16/32 | Sim |
| **exFAT** | Sim (`RECORDED_RUN` / `HEURISTIC`) | Sim | Sim | Sim | Reparo seguro seletivo | Sim (ampliar e reduzir) | Sim | Sim | Sim |
| **NTFS** | Sim (`MFT_RESIDENT` / `RECORDED_RUN` / `HEURISTIC`) | Sim | Sim | Sim | Reparo seguro seletivo | Sim (ampliar e reduzir) | Sim | Sim | Sim (incl. `$UsnJrnl`) |
| **HFS+ / HFSX** | Sim (`VERIFIED` via journal) | Sim | Sim | Sim | Reparo seguro seletivo | Sim (ampliar e reduzir) | — | Sim | Sim (incl. journal) |
| **APFS (sem criptografia)** | Sim (`SNAPSHOT` / `CHECKPOINT` / `MAPPED_ORPHAN`) | Sim | Sim | Sim | Recusado (`APFS_REPAIR_UNSUPPORTED`) | Recusado (`APFS_RESIZE_UNSUPPORTED`) | — | Recusado (`FS_WRITE_UNSUPPORTED`) | Recusado (`APFS_COW_UNSUPPORTED`) |

### Contêineres de disco e imagem forense

Detectados automaticamente exclusivamente por bytes mágicos (nunca apenas pela extensão). Sem código GPL e zero bibliotecas extras de tempo de execução.

| Contêiner | Entrada transparente (somente leitura) | Saída `image create` | Notas |
|---|---|---|---|
| **Raw** (`.img`, `.dd`) | Sim | Sim (`--compress none\|zst\|gzip`, `--split`) | Novas tentativas em setores ruins, retomada (sem compactação/divisão) |
| **E01 / EWF v1** (`.E01`, `.E02`…) | Sim (único e multissegmento) | Sim (deflate, `--split`/`--segment-size` opcionais) | Metadados de caso/evidência/examinador, MD5 + SHA-1 + SHA-256; EWF v2 recusado (`EWF_V2_UNSUPPORTED`) |
| **AFF4 v1.0** (`.aff4`, ZIP64) | Sim (ImageStream e `aff4:Map`) | Sim (`--compression stored\|deflate\|snappy\|lz4`) | Detecção estrita de `information.turtle`; criptografado recusado (`AFF4_ENCRYPTED`) |
| **VHD** (fixo / dinâmico) | Sim | — | Diferencial recusado |
| **VHDX** (fixo / dinâmico) | Sim (validado por CRC-32C) | — | Diferencial / reprodução pendente recusados |
| **QCOW / QCOW2** (v1–v3) | Sim (deflate) | — | Backing file, criptografado e zstd recusados |
| **VMDK** (`KDMV` sparse / streamOptimized / flat) | Sim | — | Multi-extent, pai e travessia recusados |
| **VDI** (fixo / dinâmico) | Sim | — | Mapa de blocos em Rust puro |
| **DMG** (Apple UDIF) | Sim (raw, zero, zlib, LZFSE) | — | Criptografado, ADC, bzip2 e LZMA recusados |

## Instalação e início rápido

Baixe o pacote da sua plataforma na [página de lançamentos](https://github.com/ziozzang/necrofs/releases), verifique `SHA256SUMS` e extraia o binário estático único.

| Sistema | Arquivo |
|---|---|
| Linux, Intel ou AMD | `necrofs-VERSION-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM | `necrofs-VERSION-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple Silicon | `necrofs-VERSION-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `necrofs-VERSION-x86_64-apple-darwin.tar.gz` |
| Windows, Intel ou AMD | `necrofs-VERSION-x86_64-pc-windows-msvc.zip` |

Os binários não são assinados: no macOS execute `xattr -d com.apple.quarantine necrofs`; no Windows escolha «Mais informações» → «Executar assim mesmo». Para compilar do código-fonte (Rust 1.100+ e compilador C): `cargo build --release`.

Mantenha atualizado via GitHub Releases (verificado com `SHA256SUMS` antes de substituir):

```sh
necrofs update --check   # apenas verificar
necrofs update           # baixar, conferir SHA-256 e substituir o binário
```

Execuções interativas de CLI fazem uma checagem diária silenciosa em segundo plano (desativada offline, em pipes, `--agent`, TUI ou com `NECROFS_NO_UPDATE_CHECK=1`).

### Início rápido na interface de dois painéis (TUI)

Ler discos físicos exige privilégios de administrador (`sudo` no Linux/macOS, «Executar como administrador» no Windows). Arquivos de imagem não exigem nenhum.

```sh
sudo ./necrofs                       # abrir a tela de dois painéis e escolher um disco
./necrofs tui --source disk.img      # abrir diretamente uma imagem ou contêiner forense
./necrofs --lang pt                  # iniciar diretamente em português
```

1. **Escolher alvo** (esquerda: discos/imagens, direita: partições e áreas). Pressione **`p`** para abrir o editor de partições (**`s`** para redimensionar, **`f`** para formatar), **`h`** para saúde S.M.A.R.T., **`k`**/`R` para verificar/reparar integridade, **`g`** para o assistente de imagem e clonagem, **`U`** para desbloquear LUKS/BitLocker (entrada ocultada), **`D`** para comparar imagens ou **`A`** para artefatos do SO.
2. **Varrer** (`F2`): Rápida (só journal), Completa (journal + mapas órfãos + espaço livre) ou Busca dirigida (`--only`).
3. **Inspecionar e copiar**: `F3` exibe prévia texto/hex; **`i`** alterna colunas forenses (entropia, MIME, sinais, SHA-1/MD5); `F4` filtra por tipo (`ATIV`/`EXCL`/`ANT`), estado, anomalias e datas MACB; `F6` mostra linha do tempo e evidências; Espaço marca arquivos; **`P`** copia um arquivo local para FAT16/32, exFAT, Ext2/3/4, NTFS ou HFS+/HFSX (protegido por confirmação).
4. **Recuperar** (`F5`): grava os arquivos marcados em outro disco (`files/`, `files_partial/`, `manifest.json`).

Pressione `F1` para ver todas as teclas (toda tecla F tem atalho por letra e `Esc`+dígito). A interface oferece 8 idiomas (`--lang en|ko|zh|ja|fr|de|pt|es` substituem, **`L`** alterna e exibe o idioma ativo); relatórios e arquivos extraídos são idênticos em todos os idiomas.

| Escolher alvo | Linha do tempo e evidências |
|---|---|
| ![Discos e suas áreas](docs/images/target.png) | ![Exclusões em ordem e histórico de um arquivo](docs/images/timeline.png) |

## Modo 1 — Recuperação somente leitura e cópia sem montagem

Todos os comandos deste modo abrem `--source` estritamente em **`O_RDONLY`**. Funciona igualmente em discos físicos (`/dev/sdb`, `/dev/rdisk4`, `\\.\PhysicalDrive1`), `.img` brutos, contêineres VM, `.E01` e `.aff4`.

```sh
# Descobrir discos, partições e assinaturas (mesmo quando a tabela desapareceu)
necrofs devices                                                   # adicione --usb só para USB
necrofs devices --source /dev/sdb                                 # lista partições, fs e container_info
necrofs inspect --source /dev/sdb --partition 2 --live-tree --json

# Resgate rápido dirigido (ativos + excluídos, pula hash completo e espaço livre; --catalog opcional)
necrofs scan --only '*.docx' --source disk.img --partition 1
necrofs dump --only /work/report.pdf --source disk.img --partition 1 --target /other-disk/selected

# Varredura rápida do journal (segundos) vs completa (retomável se interrompida, código 23)
necrofs scan --quick --source disk.img --partition 1
necrofs scan --source disk.img --partition 1 --catalog /other-disk/case.sqlite
necrofs filter --source disk.img --catalog /other-disk/case.sqlite --filter kind:deleted
necrofs dump --source disk.img --catalog /other-disk/case.sqlite --target /other-disk/recovered

# Exportação direta em arquivo único (arquivos, manifest.json, recovery.log e SHA256SUMS — zero arquivos soltos)
necrofs dump --source disk.img --archive /other-disk/quarantine.tar.zst   # também .tar.gz, .tar

# Verificação de prontidão, plano de agente e exportação de imagem/bloco Ext4 no Linux
necrofs doctor --source disk.img --target /other-disk/recovered
necrofs --agent plan --source disk.img --target /other-disk/recovered
necrofs dump --source disk.img --target restored.img --target-kind image --dry-run
```

- **Vocabulário unificado de ciclo de vida**: `LIVE` (`engine:live`, `status:LIVE`), `DELETED` e `PREV_VERSION` aparecem lado a lado. Arquivos íntegros vão para `files/`, parciais ou não verificados para `files_partial/`, e estado, intervalos e SHA-256 ficam em `manifest.json`.
- **Transparência por sistema de arquivos**:
  - **Ext2/3/4**: journal JBD2 reproduzido em memória (`VERIFIED` quando blocos, tamanho e alocação batem); mapas órfãos e espaço livre preenchem lacunas (limite padrão: 4.096 arquivos / 1 GiB, ajustável com `--max-inferred-files` / `--max-inferred-bytes`).
  - **XFS (v4 / v5 CRC32C)**: B+trees de grupo de alocação (`IABT`/`FIBT`), inodes v2/v3, forks local/extent/BMAP, diretórios v2/v3, xattrs e log circular (`0xFEEDBABA`); `check` somente leitura recusa reparo (`XFS_REPAIR_UNSUPPORTED`).
  - **Btrfs (dispositivo único)**: espelhos de superbloco (64 KiB / 64 MiB / 256 GiB), B-trees CoW, mapeamento chunk/stripe, snapshots/subvolumes, folhas órfãs e extents inline/zlib/LZO/zstd; avisa honestamente sobre dispositivos ausentes, RAID5/6/10 e checksums não verificados (`BTRFS_REPAIR_UNSUPPORTED`).
  - **F2FS**: pontos duplos (`CP_UMOUNT_FLAG`, `CP_ERROR_FLAG`, `CP_FSCK_FLAG`), bitmaps NAT/SIT, layouts node/inline/direct/indirect, busca órfã e aviso `fscrypt` (`F2FS_ENCRYPTED`); reparo recusado (`F2FS_REPAIR_UNSUPPORTED`).
  - **OpenZFS**: rótulos vdev de vdev único / espelho (L0–L3), `nvlist` XDR, anel uberblock, snapshots e checkpoints, MicroZAP/FatZAP, datas MACB SA e znode legado, Fletcher-4/SHA-256 e LZ4/gzip/zstd; reparo recusado (`ZFS_REPAIR_UNSUPPORTED`).
  - **ISO 9660 (Joliet / Rock Ridge), UDF 2.60 e SquashFS v4.0**: volumes ópticos e compactados somente leitura (apenas arquivos ativos; SquashFS gzip/LZ4/zstd); reparo recusado (`READONLY_FS_REPAIR_UNSUPPORTED`).
  - **FAT12/16/32 e exFAT**: sem journal nem data de exclusão, portanto nunca `VERIFIED` (`RECORDED_RUN` ou `HEURISTIC` com `reused_by`). Compara automaticamente FAT1/FAT2 e região de boot reserva exFAT.
  - **HFS+ / HFSX**: Allocation File, B-trees Catalog/Extents Overflow, nomes UTF-16BE (NFD→NFC no Linux/Windows), resource forks, links físicos e journal circular completo (`VERIFIED` se íntegro e não alocado).
  - **APFS (sem criptografia)**: `NXSB`/`APSB` verificados por Fletcher-64, clones (`CLONED_EXTENT`), `decmpfs` (zlib/LZVN/LZFSE) e três níveis honestos: `SNAPSHOT` (`engine:snapshot`), `CHECKPOINT` (`engine:checkpoint`) e `MAPPED_ORPHAN` (`engine:orphan`). APFS criptografado é sinalizado com `ENCRYPTED_APFS`.
  - **NTFS**: `$MFT` (incluindo `$MFT` fragmentada e `$MFTMirr`), fixups USA, `$ATTRIBUTE_LIST`, nomes UTF-16LE, intervalos esparsos, LZNT1 em Rust puro, ADS nomeados (`file:stream`), datas de exclusão `$UsnJrnl:$J` (V2/V3) e cabeçalhos `$LogFile`. Níveis: `MFT_RESIDENT`, `RECORDED_RUN`, `HEURISTIC`, `PARTIAL`, `TRIMMED_SUSPECT`. BitLocker/EFS relatados honestamente sem adivinhar.

## Modo 2 — Forense avançada e verificação de integridade

### Saúde S.M.A.R.T. antes da recuperação e identidade de hardware (`necrofs smart`)

Lê a saúde de unidades NVMe/ATA diretamente sem chamar `smartctl` (somente leitura, 0 bytes gravados, permitido com `--agent`):

```sh
necrofs devices --smart                                  # anexa resumo S.M.A.R.T. aos discos físicos
necrofs smart --source /dev/nvme0n1 --json               # NVMe Identify + Log Page 0x02 / ATA via SAT-4
necrofs smart --source disk.img --json                   # relata honestamente NOT_A_PHYSICAL_DISK
```

Sinaliza discos falhando como `CRITICAL_IMAGING_RECOMMENDED` e recomenda gerar uma imagem imediatamente antes de varrer.

### Verificador multiplataforma integrado (`necrofs check`)

Inspeciona tabelas GPT/MBR e as 12 famílias de sistemas de arquivos em somente leitura por padrão (inclusive dentro de contêineres virtuais/forenses):

```sh
necrofs check --source disk.E01 --json                                 # somente leitura (0 bytes gravados)
necrofs check --source disk.img --partition 1 --repair --dry-run       # prévia de reparos seguros
necrofs check --source disk.img --repair --out-image repaired.img      # mantém --source O_RDONLY
```

O `--repair` seletivo realiza correções seguras (restauração de superbloco/boot/GPT reserva, sincronia FAT1→FAT2, recálculo de checksum/FSInfo, recuperação de bitmaps órfãos limpos). Blocos cruzados, journals sujos/`$LogFile` NTFS, B-trees quebradas e APFS (`APFS_REPAIR_UNSUPPORTED`) são recusados com orientação para fazer `dump` somente leitura e depois `fsck`/`chkdsk`/`diskutil`.

### Multi-hash, filtros MACB, detecção de anomalias, grep e bodyfile

Cada `scan`, `filter` e `dump` calcula em passagem única **SHA-256, SHA-1, MD5**, **entropia de Shannon** e **tipo MIME** por bytes mágicos sem leituras extras:

```sh
# Correspondência IOC por lista de hashes e exclusão de lista branca
necrofs scan --source case.E01 --hashset iocs.txt --exclude-hashset nsrl.txt --json

# Busca em fluxo por conteúdo (insensível a maiúsculas opcional)
necrofs scan --source disk.img --grep "password" --grep-ignore-case --json

# Filtros MACB + atime e sinais de anomalia (TIMESTOMP_SUSPECT, HIGH_ENTROPY_MISMATCH, EXT_MIME_MISMATCH)
necrofs filter --source disk.img --filter "created>=1700000000" --filter "atime>=1700000000"
necrofs filter --source disk.img --filter "flag:TIMESTOMP_SUSPECT"
necrofs filter --source disk.img --filter "flag:EXT_MIME_MISMATCH" --filter "mime:image/*"

# Bodyfile mactime Sleuth Kit de 11 campos e linhas do tempo CSV MACB
necrofs timeline --source case.E01 --format bodyfile > bodyfile.txt
necrofs timeline --source case.E01 --format csv > timeline.csv
```

### Aquisição forense e criação de imagens (`necrofs image`)

```sh
# Backup bruto com mapa de setores defeituosos e retomada
necrofs image create --source /dev/sdb --out /other-disk/backup.img --map /other-disk/backup.map.json --resume

# Compactação em fluxo zstd ou gzip + divisão (registra raw_sha256 e compressed_sha256)
necrofs image create --source /dev/sdb --out /other-disk/backup.img.zst --compress zst --split 4GiB

# Imagem inteligente estilo Norton Ghost (pula blocos livres em volumes limpos suportados)
necrofs image create --source /dev/sdb --out /other-disk/used.img --used-only

# Imagem forense E01 (EWF v1) multissegmento com metadados do caso
necrofs image create --source /dev/sdb --format e01 --split 2GiB --out /other-disk/case01.E01 \
  --case-number 2026-01 --evidence-number EV-01 --examiner "Alice" --description "Pendrive USB"

# Imagem forense AFF4 v1.0 ZIP64 (stored, deflate, snappy ou lz4)
necrofs image create --source /dev/sdb --format aff4 --compression lz4 --out /other-disk/case01.aff4

# Restaurar imagem bruta ou contêiner em alvo desmontado não sistema (releitura SHA-256 padrão)
necrofs image write --source /other-disk/case01.E01 --target /dev/sdc --dry-run

# Clonagem direta inteligente de disco/partição (auto-expandir, auto-reduzir seguro, novos GUIDs GPT)
necrofs clone --source old.img --target new.img --smart --auto-expand --new-uuids --dry-run
necrofs clone --source big.img --target small.img --smart --auto-shrink --dry-run

# Transmitir imagem bruta/compactada direto para stdout (sem espaço local; --meta salva JSON)
necrofs image create --source /dev/sdb --out - --compress zst --meta /other-disk/backup.json > backup.img.zst
```

### Comparação, artefatos OS, escultura, YARA-lite, relatórios, desbloqueio e servidor HTTP

Todas as operações abaixo são estritamente somente leitura (0 bytes gravados; permitidas em `--agent`):

```sh
# Comparar duas imagens nas 12 famílias (sinaliza suspeitas de ransomware e --blocks opcional)
necrofs diff --before before.img --after after.img --blocks --block-size 4096 --json

# Extrair artefatos OS (linhas SQLite excluídas, .lnk, .pf, .evtx, Registro, Zone.Identifier, quarantine)
necrofs artifacts --source disk.img --partition 1 --kind all --json

# Escultura universal em espaço não alocado (14+ formatos; pula blocos alocados se o bitmap estiver limpo)
necrofs carve --source disk.img --partition 1 --types pdf,png,jpg,zip,sqlite --out /other-disk/carved

# Regras YARA-lite sem dependências externas nas 12 famílias de sistemas de arquivos
necrofs scan --source disk.img --rules ioc.yar --filter flag:YARA_MATCH --json

# Relatório forense offline HTML ou Markdown em arquivo único (CSS inline apenas, zero CDN/JS/fontes)
necrofs report --source after.img --before before.img --out case.html --rules ioc.yar --include-artifacts --include-check --include-smart

# Ler volumes criptografados/empilhados apenas com chaves do usuário (LUKS1/2, BitLocker, LVM2, mdadm RAID0/1/5)
necrofs scan --source luks.img --passphrase-file key.txt
necrofs scan --source bitlocker.img --recovery-key-file recovery48.txt
necrofs scan --source raid0.img --member raid1.img

# Servir disco/imagem/contêiner somente leitura via HTTP/1.1 byte ranges (gravações retornam 405)
necrofs serve --source disk.img --bind 127.0.0.1:8787 --token-file serve.token

# Inspecionar ou recuperar de imagem remota HTTP/HTTPS com cabeçalhos de autenticação
necrofs devices --source http://127.0.0.1:8787/disk.img --http-token-file serve.token
necrofs artifacts --source http://127.0.0.1:8787/disk.img --partition 1 --kind sqlite --http-header "X-Case-Id: 42" --json
```

### v1.2.0 Mapa visual de setores, editor de metadados, fluxos TUI e interop expandida

- **Mapa visual 2D de setores & inspetor Hex+ASCII (`necrofs map`, TUI `M`)**: visualização somente leitura estilo Norton Disk Doctor (`Bad > Metadata > Journal > Deleted > Used > Free`), zoom, sobreposição de mapfile de resgate e dump Hex+ASCII anotado (permitido em `--agent`).
- **Editor de metadados sem montagem (`necrofs meta show|set`, TUI `E`)**: edita rótulos, UUIDs/seriais, IDs GPT/MBR e flags dirty em Ext2/3/4, FAT16/32, exFAT, NTFS, HFS+/HFSX, XFS v4/v5 e GPT/MBR preservando checksums e backups. Simulação por padrão, `--shadow-overlay`/`--out-image`, gravação direta protegida por flags humanas e backup `NFOVL001` (`kernel_notified: false`).
- **Fluxos TUI (8 idiomas)**: assistente de resgate multipasse (`g`), exportação `F5` direto para nova imagem GPT `.img` (FAT32/exFAT/Ext4/NTFS), busca rápida `O` (CLI `scan --stop-after <COUNT>`), diagnóstico de boot `B` somente leitura e menus roláveis para terminais compactos.
- **Interoperabilidade OS expandida**: ISO 9660 (`xorriso` Joliet/Rock Ridge, correção de arquivos vazios com LBA compartilhado), SquashFS v4, UDF, macOS APFS (`hdiutil` UDRW/UDZO, correções `0xD8`/`OMAP_VAL_DELETED`/`xp_desc_blocks`) e OpenZFS (ignorado com segurança quando ausente).

### v1.1.0 Recuperação profunda, resgate, reparo de boot e overlay shadow

- **Overlay Copy-on-Write shadow (`NFOVL001`)**: `--shadow-overlay <PATH>` em `check --repair`, `part`, `fs put|mkdir|rm` e `boot repair` mantém `--source` em `O_RDONLY`; `--overlay <PATH>` permite pré-visualização em todos os comandos de leitura (incluindo `boot check`). `necrofs overlay inspect|apply|rollback` opera em simulação por padrão com backup reversível `.nfovlbak` e validação de impressão digital (`OVERLAY_SOURCE_MISMATCH`).
- **Imagem de resgate multipasse (`necrofs image rescue`)**: mapfile compatível com `ddrescue` (`--resume`, 0 releituras), prioridade para metadados e arquivos ativos e cópia em 4 fases.
- **Diagnóstico e reparo de boot sem montagem (`necrofs boot check|repair`)**: UEFI ESP PE, hives Windows BCD `regf` GUID/MBR, Linux `systemd-boot`/GRUB/`/etc/fstab` UUID/PARTUUID e flags MBR; simulação por padrão, backup `.nfpart`, `--out-image`/`--shadow-overlay`, escrita apenas em disco (`kernel_notified: false`).
- **Fallback de cabeçalhos de backup, rollback e carving fragmentado**: VBR de backup FAT32/exFAT/NTFS, cabeçalho alternativo HFS+/HFSX, superbloco AG1 XFS, rollback Btrfs `super_roots[4]`, duplo checkpoint F2FS e `necrofs carve --fragmented` (PNG, SQLite, JPEG).
- **Escrita B-tree de diretórios grandes NTFS**: promoção `$INDEX_ALLOCATION`, divisões de altura ≥ 2 e rebalanceamento em `fs rm` (validado com 85 arquivos `mkntfs`).
- **Varredura em streaming ao vivo e sparkline**: a TUI permite navegar, pré-visualizar e exportar durante a varredura (pausa automática ao recuperar) com barra inferior `▁▂▃▄▅▆▇█`, MiB/s, posição/tamanho de bloco, tempo/ETA e `z` pausa / `Z` parar (8 idiomas). CLI `scan --stream` emite NDJSON com commits SQLite WAL.

## Usar como biblioteca Rust

Desative os recursos padrão (`cli`, `tui`, `update`) para incorporar o núcleo leve sem `clap`, `crossterm`, `unicode-width` ou `ureq`:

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
// Decodificação S.M.A.R.T. offline: decode_nvme_smart(&log_page_512, Some(&identify_4096))?;
```

Flags disponíveis: `cli` (`dep:clap`), `tui` (`cli`, `dep:crossterm`, `dep:unicode-width`), `update` (`dep:ureq`); `default = ["cli", "tui", "update"]`. Módulos públicos: `disk`, `scan` (`catalog`, `filters`), `extract` (`filters`, `verify`), `check`, `forensics`, `smart`, `part`, `part_resize`, `image`, `diff`, `artifacts`, além de `BlockReader`, `Error` e `Result`.

## Usar em C ou Python (`ffi/`, `python/`)

O membro `ffi/` (`necrofs-ffi`) expõe a biblioteca somente leitura por uma pequena ABI C: cada função recebe um caminho de origem e um objeto JSON opcional e devolve um documento JSON. `cargo build --release -p necrofs-ffi` gera `libnecrofs_ffi.so` / `.dylib` / `necrofs_ffi.dll` e a biblioteca estática `libnecrofs_ffi.a` / `necrofs_ffi.lib` em `target/release/`. O cabeçalho [`ffi/include/necrofs.h`](ffi/include/necrofs.h) documenta a propriedade: libere resultados com `necrofs_string_free`, `necrofs_last_error()` descreve o último erro da thread como `{"code", "message"}` e nenhum panic Rust cruza a fronteira. Apenas operações somente leitura são exportadas (`probe`, `scan`, `extract` para armazenamento separado, `check`, `smart_decode`, `hash_file`).

```c
#include "necrofs.h"
char *json = necrofs_scan("disk.img", "{\"partition\":1,\"filters\":[\"kind:deleted\"]}");
if (json) { puts(json); necrofs_string_free(json); } else { puts(necrofs_last_error()); }
```

O pacote Python [`python/necrofs`](python/README.md) carrega a biblioteca compartilhada via `ctypes` (`$NECROFS_LIB` ou pasta do pacote), devolve dicionários comuns e lança `necrofs.NecrofsError` em caso de falha:

```python
import necrofs  # PYTHONPATH=python NECROFS_LIB=target/release/libnecrofs_ffi.so
report = necrofs.scan("disk.img", partition=1, only=["*.pdf"])
result = necrofs.extract("disk.img", "/mnt/other/recovered", partition=1, only=["*.pdf"])
assert result["verify_failures"] == 0  # cada arquivo relido e verificado por SHA-256
```

`cargo test -p necrofs-ffi` (ou `cargo test --workspace`) roda os testes Rust C-ABI, vincula um teste em C com `cc` e executa `python/tests` via pytest ou unittest em imagens sintéticas FAT32 e Ext4.

## Modo 3 — Ferramenta de partições (`necrofs part` e TUI `p`)

Gerencie tabelas GPT/MBR e redimensione partições e sistemas de arquivos offline em discos ou arquivos `.img` brutos pela CLI (`necrofs part ...`) ou TUI (**`p`** na tela de alvo, **`s`** para redimensionar).

```sh
# Inspeção somente leitura, recuperação de assinaturas e prévia dry-run (0 bytes gravados)
necrofs part list --source copy.img
necrofs part init --source copy.img --scheme gpt --dry-run
necrofs part recover --source copy.img --dry-run
necrofs part repair --source copy.img --dry-run

# Redimensionamento offline partição + sistema (--out-image mantém --source O_RDONLY)
necrofs part resize --source copy.img --partition 1 --size 32MiB --dry-run
necrofs part resize --source copy.img --partition 1 --size min --out-image resized.img
necrofs part resize --source copy.img --partition 1 --size max --dry-run

# Formatação de partição em Rust puro (FAT16/32, exFAT, Ext4, NTFS; dry-run por padrão)
necrofs part format --source copy.img --partition 1 --fs ext4 --label DATA --dry-run

# Backup e reversão exata byte a byte (.nfpart com verificação SHA-256)
necrofs part backup --source copy.img --out table.nfpart
necrofs part restore-backup --source copy.img --backup table.nfpart --dry-run
```

- Subcomandos: `list`, `init`, `add`, `delete`, `edit`, `grow`, `resize`, `format`, `repair`, `recover`, `backup`, `restore-backup`.
- **Ordem segura e gravação só no disco**: reduzir realoca os dados finais e sincroniza o sistema **antes** de diminuir a partição; ampliar expande o limite e sincroniza **antes** de crescer o sistema. Grava apenas nos setores de disco/imagem (`sync_all()`, `kernel_notified: false` — sem `BLKPG`, `BLKRRPART` ou `IOCTL_DISK_UPDATE_PROPERTIES`). Reconecte ou rode `partprobe` para o sistema enxergar o novo layout.
- Backup `.nfpart` automático antes de gravar (exceto `--no-backup`). Recusa contêineres (`READONLY_CONTAINER`), sistemas sujos (`DIRTY_FILESYSTEM`), falta de espaço (`INSUFFICIENT_SPACE`), sobreposições (`OVERLAPPING_PARTITION`), volumes criptografados (`ENCRYPTED_FILESYSTEM`) e APFS (`APFS_RESIZE_UNSUPPORTED`).

## Modo 4 — Operações explicitamente protegidas contra gravação

Todo comando normal de inspeção/recuperação permanece estritamente `O_RDONLY`. Qualquer comando que altere bytes exige confirmações explícitas:

```sh
# Cópia, criação de pasta e remoção sem montagem (FAT16/32, exFAT, Ext2/3/4, NTFS, HFS+/HFSX)
necrofs fs put --source disk.img --file report.txt --dest /report.txt --dry-run
necrofs fs mkdir --source disk.img --path /notes --out-image updated.img
necrofs fs rm --source disk.img --path /old.txt --dry-run

# Zeragem seletiva de dados, metadados e registros de journal correspondentes
necrofs wipe --source copy.img --match "secret.txt" --dry-run
necrofs wipe --source copy.img --match "secret.txt" --out-image sanitized.img
necrofs wipe --source copy.img --match "secret.txt" --clear-journal --allow-write --i-understand-this-erases
```

### Barreiras de segurança unificadas

| Comando | Modo padrão | Modo cópia (mantém `--source` `O_RDONLY`) | Confirmação de gravação local | Gravação `--agent` local | Disco montado / sistema | Contêineres |
|---|---|---|---|---|---|---|
| `smart` / `devices --smart` | Somente leitura (0 B) | — | — | Permitido (somente leitura) | Consulta somente leitura | Relata `NOT_A_PHYSICAL_DISK` |
| `diff` / `artifacts` / `carve` / `report` | Somente leitura (0 B) | — | — | Permitido (somente leitura) | Montagem RO segura | Permitido (somente leitura, incl. HTTP) |
| `serve` | Somente leitura HTTP/1.1 (`405` em escrita) | — | — | Permitido (somente leitura) | Montagem RO segura | Servido somente leitura; fora de loopback exige auth ou `--allow-unauthenticated` |
| `check` (sem `--repair`) | Somente leitura (0 B) | — | — | Permitido (somente leitura) | Avisa em montagem RO | Permitido (somente leitura, incl. HTTP) |
| `check --repair` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <ORIGEM_EXATA>` | Recusado (saída 22, `HUMAN_REQUIRED`) | Recusado (saída 22) | Recusado (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `fs put/mkdir/rm` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases <ORIGEM_EXATA>` | Recusado (saída 22, `HUMAN_REQUIRED`) | Recusado (saída 22) | Recusado (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `part` (mutação) / `resize` | `--dry-run` (0 B) | `--out-image NEW_FILE` (`resize`) | `--allow-write` + `--i-understand-this-erases <ORIGEM_EXATA>` | Recusado (saída 22, `HUMAN_REQUIRED`) | Recusado (saída 22) | Recusado (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |
| `wipe` | `--dry-run` (0 B) | `--out-image NEW_FILE` | `--allow-write` + `--i-understand-this-erases` | Recusado (saída 22, `HUMAN_REQUIRED`) | Recusado (saída 22) | Recusado (só bruto; remoto saída 22) |
| `image write` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases` | Recusado (saída 22, `HUMAN_REQUIRED`) | Alvo recusado (saída 22) | Descompactado somente leitura na origem |
| `clone` | `--dry-run` (0 B) | — | `--allow-write` + `--i-understand-this-erases <ALVO_EXATO>` | Recusado (saída 22, `HUMAN_REQUIRED`) | Alvo recusado (saída 22) | Origem descompactada; alvo recusado (`READONLY_CONTAINER` / `REMOTE_SOURCE_READONLY`) |

## Limites honestos

- Não recupera dados sobrescritos no local nem apagados por SSD TRIM. Zeragem lógica (`wipe`) em SSD/NVMe/USB flash não garante apagamento físico das células devido ao wear leveling FTL (`SSD_WEAR_LEVELING_CAVEAT`).
- Não desbloqueia volumes criptografados sem frase secreta, chave mestra ou senha de recuperação BitLocker de 48 dígitos fornecida pelo usuário (`UNLOCK_FAILED`, saída 20). BitLocker legado AES-CBC/Elephant, volumes apenas TPM sem protetor de recuperação, EFS, FileVault e APFS criptografado por hardware Apple Silicon não são suportados.
- Não lê pools finos LVM2, RAID6/10, pools ZFS criptografados ou multi-vdev RAID-Z (`ZFS_ENCRYPTED`, `ZFS_MISSING_VDEV`) ou sistemas fora das 12 famílias suportadas (Ext2/3/4, XFS, Btrfs, F2FS, OpenZFS, ISO 9660, UDF 2.60, SquashFS v4.0, FAT12/16/32, exFAT, NTFS, HFS+/HFSX e APFS sem criptografia). Fontes HTTP/HTTPS remotas são estritamente somente leitura (`REMOTE_SOURCE_READONLY`, saída 22) e ainda não aplicam desbloqueio de gerenciador de volumes.
- Não lê EWF v2 (`.Ex01`, `EWF_V2_UNSUPPORTED`), AFF4 criptografado (`AFF4_ENCRYPTED`), contêineres VM diferenciais/backing-file/criptografados nem QCOW2 zstd.
- Não realiza reparo no local, redimensionamento, escrita sem montagem nem zeragem seletiva em APFS; XFS, Btrfs, F2FS, OpenZFS, ISO 9660, UDF e SquashFS v4 são somente leitura (`XFS_REPAIR_UNSUPPORTED`, `BTRFS_REPAIR_UNSUPPORTED`, `F2FS_REPAIR_UNSUPPORTED`, `ZFS_REPAIR_UNSUPPORTED`, `READONLY_FS_REPAIR_UNSUPPORTED`); escritas `fs` cobrem FAT16/32, exFAT, Ext2/3/4, NTFS e HFS+/HFSX (APFS e FAT12 retornam `FS_WRITE_UNSUPPORTED`; BitLocker retorna `BITLOCKER_ENCRYPTED`).
- Btrfs de dispositivo único não reconstrói RAID5/6/10 nem dispositivos ausentes (`BTRFS_RAID_UNSUPPORTED`, `BTRFS_MISSING_DEVICE`); F2FS não descriptografa `fscrypt` (`F2FS_ENCRYPTED`); pontes USB que bloqueiam pass-through S.M.A.R.T. retornam `SMART_UNSUPPORTED_BY_BRIDGE`.
- Reprodução completa redo/undo de `$LogFile` NTFS não é documentada publicamente e não é tentada; arquivos FAT/exFAT nunca são marcados `VERIFIED` e não têm carimbo de exclusão.
- Exportar para nova imagem Ext ou dispositivo de bloco (`dump --target-kind image|block`) exige `mke2fs`/`debugfs` no Linux (exportações de pasta e `--archive` funcionam em todos os sistemas).
- **Escopo de testes**:
  - **Interoperabilidade real com ferramentas do SO verificada** (`tests/os_interop.rs`, job CI `interop` Ubuntu & macOS, sem montagem / `/dev` / `sudo`): Ext2/3/4 (`e2fsprogs`), FAT16/32 (`dosfstools`), exFAT (`exfatprogs`), NTFS (`ntfs-3g`), XFS (`xfsprogs`), Btrfs (`btrfs-progs`), F2FS (`f2fs-tools`), VHD/VHDX/QCOW2/VMDK (`qemu-utils`), macOS HFS+ e DMG `UDRW`/`UDZO`/`ULFO` (`hdiutil`), e `part format` verificado por `fsck.vfat`/`fsck.exfat`/`e2fsck`/`ntfsfix`.
  - **Apenas imagens sintéticas conforme especificação**: OpenZFS, ISO 9660, UDF 2.60 e SquashFS v4.0 (ainda não testados contra `zpool`, `genisoimage`, `mkudffs` ou `mksquashfs`), consultas físicas S.M.A.R.T., volumes criptografados/empilhados (`lvm2`/`mdadm`/`cryptsetup`/BitLocker), discos físicos USB/NVMe/SATA e `chkdsk` nativo do Windows. Trabalhe sempre em uma cópia de imagem quando possível.

## Mapa da documentação

| Documento | Finalidade |
|---|---|
| [SPEC.md](docs/SPEC.md) · [한국어](docs/SPEC.ko.md) | Especificação completa de recursos, esquemas, contêineres e segurança |
| [ONDISK.md](docs/ONDISK.md) · [한국어](docs/ONDISK.ko.md) | Registro de formatos em disco (Ext, XFS, Btrfs, F2FS, FAT/exFAT, HFS+/HFSX, APFS, NTFS, contêineres VM & E01/AFF4, GPT/MBR/`.nfpart`) |
| [DECISIONS.md](docs/DECISIONS.md) · [한국어](docs/DECISIONS.ko.md) | Decisões arquiteturais sequenciais (`D1`–`D165`) |
| [TESTING.md](docs/TESTING.md) · [한국어](docs/TESTING.ko.md) | Estratégia de testes, fixtures e suítes de verificação |
| [PLATFORMS.md](docs/PLATFORMS.md) · [한국어](docs/PLATFORMS.ko.md) | Internals de Linux, macOS e Windows e matriz de dispositivos |
| [PROGRESS.md](docs/PROGRESS.md) · [한국어](docs/PROGRESS.ko.md) | Evidências de verificação etapa por etapa e logs de teste |
| [CHANGELOG.md](CHANGELOG.md) | Histórico de versões (`0.2.0`–`1.2.0`) |
| [docs/agent/](docs/agent/workflow.md) · [한국어](docs/agent/workflow.ko.md) | Manual embutido (`necrofs agent-guide`): fluxo, segurança, códigos de saída, filtros, motores, saídas, limites e solução de problemas |
| [docs/design/necrofs-v0.2-review.md](docs/design/necrofs-v0.2-review.md) · [한국어](docs/design/necrofs-v0.2-review.ko.md) | Revisão histórica de design v0.2 (mantida como referência) |
| [AGENTS.md](AGENTS.md) · [한국어](AGENTS.ko.md) | Guia para contribuidores do repositório |

O SQLite é compilado internamente (`rusqlite` bundled), então a compilação exige apenas Rust e um compilador C. Execute `cargo test --test portable` para o fluxo portátil em qualquer sistema; a suíte Linux completa (`cargo test`) também usa Python 3.11+, zstd e e2fsprogs.

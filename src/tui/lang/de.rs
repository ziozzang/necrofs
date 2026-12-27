//! German. The left side is the English text as it stands in the code. A missing row shows English.

pub(super) const TABLE: &[(&str, &str)] = &[
    (crate::tui::help::TEXT, HELP),
    ("PAUSED", "PAUSE"),
    ("STALLED", "STOPPT"),
    ("ETA", "REST"),
    (
        "Live scan started. Browse and recover while scanning (z pause, Z stop).",
        "Live-Scan gestartet. Stöbern/Retten aktiv (z Pause, Z Stopp).",
    ),
    (
        "Scan paused (z to resume).",
        "Scan pausiert (z zum Fortsetzen).",
    ),
    ("Scan resumed.", "Scan fortgesetzt."),
    (
        "Scan paused briefly for recovery...",
        "Scan für die Rettung kurz pausiert...",
    ),
    (
        "Scan stopped. Found files kept for browsing and recovery.",
        "Scan gestoppt. Gefundene Dateien bleiben zum Stöbern und Retten erhalten.",
    ),
    (
        "Scanning... found files will appear here as they are discovered.",
        "Scanne... gefundene Dateien erscheinen hier laufend.",
    ),
    ("Stopping scan...", "Scan wird gestoppt..."),
    ("layout notes", "Strukturhinweise"),
    (
        "Only the first part of the disk was searched. The last row searches all of it.",
        "Nur der Anfang der Platte wurde durchsucht. Die letzte Zeile durchsucht alles.",
    ),
    ("Names", "Namen"),
    ("external", "extern"),
    (
        "change names Windows or exFAT cannot hold",
        "Namen für Windows oder exFAT anpassen",
    ),
    (
        "Names changed to fit the destination, listed in the manifest:",
        "Für das Ziel angepasste Namen, im Manifest aufgeführt:",
    ),
    (
        "Continued from the interrupted scan.",
        "Nach dem unterbrochenen Suchlauf fortgesetzt.",
    ),
    (
        "The free-space search stopped at a limit, so more deleted files may exist. Run necrofs scan with a higher limit and another catalog:",
        "Die Suche im freien Speicher erreichte ihr Limit; weitere gelöschte Dateien können existieren. Starten Sie necrofs scan mit höherem Limit und neuem Katalog:",
    ),
    (
        "An earlier full scan was interrupted. A full scan goes on from there.",
        "Ein früherer Vollscan wurde unterbrochen. Ein neuer Vollscan setzt dort fort.",
    ),
    (
        "The scan was stopped. Progress is kept. Start a full scan to go on.",
        "Der Suchlauf wurde gestoppt. Der Fortschritt bleibt erhalten. Starten Sie einen Vollscan zum Fortsetzen.",
    ),
    (" (unwritten)", " (unbeschrieben)"),
    (" Esc close ", " Esc schließen "),
    (" No.", " Nr."),
    (" Reading... Esc stops ", " Lese… Esc stoppt "),
    (
        " Up/Down scroll, Esc close ",
        " ↑↓ scrollen, Esc schließen ",
    ),
    (" [ Back to disks ]", " [ Zurück zu Laufwerken ]"),
    (" [ Open an image file... ]", " [ Abbilddatei öffnen… ]"),
    (
        " [ Search for unlisted ext ranges... ]",
        " [ Weitere ext-Bereiche suchen… ]",
    ),
    (" [ Type a path... ]", " [ Pfad eingeben… ]"),
    (" files", " Dateien"),
    ("! damaged", "! beschädigt"),
    ("(empty file)", "(leere Datei)"),
    ("0 no data", "0 keine Daten"),
    ("A different disk", "Anderes Laufwerk"),
    (
        "A new file for full scan results. Keep it off the source disk.",
        "Eine neue Datei für Vollscan-Ergebnisse. Nicht auf der Quellplatte speichern.",
    ),
    (
        "A quick scan is an estimate and cannot start a recovery. A full scan records the source hash and checks each file first.",
        "Ein Schnellscan ist nur eine Schätzung und erlaubt keine Rettung. Der Vollscan berechnet den Quell-Hash und prüft jede Datei zuerst.",
    ),
    (
        "An estimate from the journal only. A file missing here may still be recoverable. A full scan also searches free space.",
        "Schätzung allein aus dem Journal. Fehlende Dateien können dennoch rettbar sein. Der Vollscan durchsucht auch freien Speicher.",
    ),
    ("Apply", "Anwenden"),
    ("Cancel", "Abbrechen"),
    ("Catalog", "Katalog"),
    ("Change line style", "Linienstil ändern"),
    (
        "Check files from the journal",
        "Dateien aus dem Journal prüfen",
    ),
    (
        "Check the disk connection and free space.",
        "Prüfen Sie die Verbindung und den freien Speicherplatz.",
    ),
    ("Check transactions", "Transaktionen prüfen"),
    (
        "Check whether the device was removed, then refresh the list.",
        "Prüfen Sie, ob das Gerät entfernt wurde, und aktualisieren Sie die Liste.",
    ),
    ("Checking the destination...", "Ziel wird geprüft…"),
    ("Checking the range", "Bereich wird geprüft"),
    (
        "Checking the reconnected disk",
        "Wieder angeschlossene Platte wird geprüft",
    ),
    (
        "Choose a file to view.",
        "Wählen Sie eine Datei zur Ansicht.",
    ),
    (
        "Choose a new or empty folder on a different disk from the source.",
        "Wählen Sie einen neuen oder leeren Ordner auf einem anderen Laufwerk als der Quelle.",
    ),
    (
        "Choose a range marked ext3 or ext4 on the right.",
        "Wählen Sie rechts einen als ext3 oder ext4 markierten Bereich.",
    ),
    ("Choose a target first.", "Wählen Sie zuerst ein Ziel."),
    (
        "Choose an image file or folder. Disks are in the disk list on the first row.",
        "Wählen Sie eine Abbilddatei oder einen Ordner. Laufwerke stehen oben in der Liste.",
    ),
    ("Choose target", "Ziel wählen"),
    ("Clear all marks", "Alle Markierungen löschen"),
    ("Close", "Schließen"),
    ("Commit time", "Commit-Zeit"),
    ("Confirm target and scan", "Ziel bestätigen und scannen"),
    ("Connected disks", "Verbundene Laufwerke"),
    ("Continue", "Weiter"),
    ("Files:", "Dateien:"),
    ("LIVE", "AKT"),
    ("DEL", "ENTF"),
    ("PREV", "VOR"),
    ("live", "aktiv"),
    ("del", "gel."),
    ("prev", "vorh."),
    ("ok", "ok"),
    ("live filesystem", "aktives Dateisystem"),
    (
        "live: intact file currently present on the disk",
        "ok: intakte Datei, aktuell auf der Platte vorhanden",
    ),
    ("live file (not deleted)", "aktive Datei (nicht gelöscht)"),
    ("deleted file (recovery)", "gelöschte Datei (Rettung)"),
    (
        "earlier version of existing file",
        "frühere Version einer vorhandenen Datei",
    ),
    (
        "This file currently exists on the filesystem (not deleted).",
        "Diese Datei existiert aktuell im Dateisystem (nicht gelöscht).",
    ),
    ("Targeted scan", "Zielsuche"),
    ("Targeted scan finished", "Zielsuche beendet"),
    (
        "Find specific file (fast)",
        "Bestimmte Datei suchen (schnell)",
    ),
    (
        "Enter a path, filename, or glob (like *.docx). Skips full-source hashing and free-space carving.",
        "Pfad, Dateiname oder Muster (*.docx) eingeben. Überspringt Gesamt-Hash und Freispeicher-Suche.",
    ),
    (
        "Type a path, filename, or glob pattern (comma-separated for multiple). Example: /work/report.pdf or *.docx",
        "Pfad, Name oder Muster eingeben (mehrere per Komma trennen). Beispiel: /work/report.pdf oder *.docx",
    ),
    ("Pattern", "Muster"),
    (
        "No matching live or deleted file was found. Unnamed carved data requires a full scan.",
        "Keine passende aktive oder gelöschte Datei gefunden. Namenlose Freispeicher-Daten erfordern einen Vollscan.",
    ),
    (
        "Intact live and verified files go under files/. Everything else goes under files_partial/.",
        "Intakte aktive und geprüfte Dateien landen in files/, alles andere in files_partial/.",
    ),
    ("Deleted before", "Gelöscht vor"),
    ("Deleted from", "Gelöscht ab"),
    ("Deletion time", "Löschzeitpunkt"),
    ("Deletion time unknown", "Löschzeitpunkt unbekannt"),
    ("Destination", "Ziel"),
    ("Disconnected", "Getrennt"),
    ("Disk", "Laufwerk"),
    ("Disk removed", "Laufwerk entfernt"),
    ("Do not wait", "Nicht warten"),
    ("Down", "Runter"),
    ("Elapsed", "Vergangen"),
    ("Engine message", "Meldung der Engine"),
    (
        "Enlarge the window to 40x12 or more.",
        "Vergrößern Sie das Fenster auf mindestens 40x12.",
    ),
    ("Enter chooses this range.", "Enter wählt diesen Bereich."),
    (
        "Enter opens it read-only and lists its ranges.",
        "Enter öffnet schreibgeschützt und listet Bereiche auf.",
    ),
    (
        "Enter opens, Backspace goes up",
        "Enter öffnet, Backspace eine Ebene hoch",
    ),
    ("Esc stops", "Esc stoppt"),
    (
        "Esc: press 1-9 or 0 for F1-F10",
        "Esc: 1-9 oder 0 für F1-F10 drücken",
    ),
    (
        "F5 creates a new folder here",
        "F5 erstellt hier einen neuen Ordner",
    ),
    ("File", "Datei"),
    ("Files", "Dateien"),
    ("Exit", "Ende"),
    ("Files found", "Gefundene Dateien"),
    (
        "Files that were not verified are under files_partial/. They may differ from the originals. Check their damaged ranges in the manifest.",
        "Ungeprüfte Dateien liegen in files_partial/. Sie können vom Original abweichen. Beschädigte Bereiche stehen im Manifest.",
    ),
    ("Filter", "Filter"),
    ("Find", "Finden"),
    ("Find by name", "Nach Namen suchen"),
    ("First", "Anfang"),
    ("Folder", "Ordner"),
    ("Found", "Gefunden"),
    ("Found by", "Gefunden durch"),
    ("Found through", "Gefunden über"),
    ("Free", "Frei"),
    ("Full scan", "Vollscan"),
    ("Full scan finished", "Vollscan beendet"),
    ("Full scan needed", "Vollscan erforderlich"),
    ("Git/Vim trace", "Git/Vim-Spur"),
    ("FAT/exFAT directory entry", "FAT/exFAT-Verzeichniseintrag"),
    ("APFS snapshot", "APFS-Schnappschuss"),
    ("APFS checkpoint", "APFS-Prüfpunkt"),
    ("snapshot", "Schnappschuss"),
    ("checkpoint", "Prüfpunkt"),
    ("Read HFS+ catalog", "HFS+-Katalog lesen"),
    ("Read HFS+ journal", "HFS+-Journal lesen"),
    (
        "Check HFS+ journal candidates",
        "HFS+-Journalkandidaten prüfen",
    ),
    ("Read APFS volumes", "APFS-Volumes lesen"),
    ("Scan APFS checkpoints", "APFS-Prüfpunkte scannen"),
    (
        "Scan leftover APFS nodes",
        "Verbleibende APFS-Knoten scannen",
    ),
    ("Check APFS candidates", "APFS-Kandidaten prüfen"),
    ("Read Btrfs subvolumes", "Btrfs-Subvolumes lesen"),
    (
        "Scan orphan Btrfs leaves",
        "Verwaiste Btrfs-Blätter scannen",
    ),
    ("Check Btrfs candidates", "Btrfs-Kandidaten prüfen"),
    (
        "Recovered from a Btrfs snapshot (highest confidence).",
        "Aus einem Btrfs-Schnappschuss gerettet (höchste Zuverlässigkeit).",
    ),
    (
        "Recovered from an unreferenced older-generation Btrfs leaf node (medium confidence).",
        "Aus einem nicht referenzierten älteren Btrfs-Blattknoten gerettet (mittlere Zuverlässigkeit).",
    ),
    (
        "transparently compressed (Btrfs)",
        "transparent komprimiert (Btrfs)",
    ),
    (
        "Recovered from an immutable APFS snapshot (highest confidence).",
        "Aus einem unveränderlichen APFS-Schnappschuss gerettet (höchste Zuverlässigkeit).",
    ),
    (
        "Recovered from an HFS+ journal catalog record (high confidence).",
        "Aus einem Katalogeintrag des HFS+-Journals gerettet (hohe Zuverlässigkeit).",
    ),
    (
        "Recovered from an earlier APFS container checkpoint (high confidence).",
        "Aus einem früheren APFS-Container-Prüfpunkt gerettet (hohe Zuverlässigkeit).",
    ),
    (
        "Recovered from a leftover unallocated APFS B-tree node (medium confidence).",
        "Aus einem verbliebenen freien APFS-B-Tree-Knoten gerettet (mittlere Zuverlässigkeit).",
    ),
    (
        "transparently compressed (decmpfs)",
        "transparent komprimiert (decmpfs)",
    ),
    ("resource fork", "Ressourcen-Fork"),
    ("HFS+ hard link", "HFS+-Hardlink"),
    (
        "blocks shared with a live file or clone",
        "Blöcke mit aktiver Datei oder Klon geteilt",
    ),
    (
        "journal ring wrapped or partially overwritten",
        "Ringjournal übergelaufen oder teilweise überschrieben",
    ),
    ("journal checksum failed", "Journal-Prüfsumme fehlerhaft"),
    ("decompression failed", "Dekomprimierung fehlgeschlagen"),
    ("NTFS MFT record", "NTFS-MFT-Eintrag"),
    ("Read MFT records", "MFT-Einträge lesen"),
    ("Check deleted MFT records", "Gelöschte MFT-Einträge prüfen"),
    ("Check F2FS candidates", "F2FS-Kandidaten prüfen"),
    (
        "Payload bytes are stored directly inside the MFT record.",
        "Nutzdaten liegen direkt im MFT-Eintrag.",
    ),
    (
        "The runlist is intact and corroborated by $UsnJrnl or $LogFile.",
        "Die Runlist ist intakt und durch $UsnJrnl oder $LogFile bestätigt.",
    ),
    (
        "Only the MFT runlist survived without $UsnJrnl or $LogFile corroboration.",
        "Nur die MFT-Runlist blieb erhalten, ohne Bestätigung durch $UsnJrnl oder $LogFile.",
    ),
    (
        "NTFS candidates are reported honestly with their evidence and are never marked Ext-verified.",
        "NTFS-Kandidaten werden ehrlich mit ihrer Beweislage gemeldet und nie als Ext-geprüft markiert.",
    ),
    (
        "stored inline inside the MFT record",
        "direkt im MFT-Eintrag gespeichert",
    ),
    ("corroborated by $UsnJrnl:$J", "bestätigt durch $UsnJrnl:$J"),
    ("referenced by $LogFile", "referenziert in $LogFile"),
    (
        "MFT LSN predates the oldest $LogFile entry",
        "MFT-LSN ist älter als der älteste $LogFile-Eintrag",
    ),
    (
        "no $UsnJrnl or $LogFile corroboration",
        "keine Bestätigung durch $UsnJrnl oder $LogFile",
    ),
    ("LZNT1 compressed stream", "LZNT1-komprimierter Datenstrom"),
    (
        "sparse stream with zero-filled holes",
        "Sparse-Datenstrom mit Null-Lücken",
    ),
    (
        "named Alternate Data Stream",
        "benannter alternativer Datenstrom (ADS)",
    ),
    (
        "EFS encrypted; key required",
        "EFS-verschlüsselt; Schlüssel erforderlich",
    ),
    (
        "parent folder MFT record was reused",
        "MFT-Eintrag des Elternordners wurde wiederverwendet",
    ),
    (
        "some $ATTRIBUTE_LIST extents were missing",
        "einige $ATTRIBUTE_LIST-Extents fehlten",
    ),
    (
        "no surviving $FILE_NAME attribute",
        "kein erhaltenes $FILE_NAME-Attribut",
    ),
    ("Read folders", "Ordner lesen"),
    ("Check deleted files", "Gelöschte Dateien prüfen"),
    ("Hash the whole source", "Gesamte Quelle hashen"),
    ("Help", "Hilfe"),
    ("Image:", "Abbild:"),
    ("Invert marks", "Markierung umkehren"),
    ("Is this the same disk?", "Ist dies dasselbe Laufwerk?"),
    (
        "It may belong to another source. Enter a new file name. The existing file was not changed.",
        "Möglicherweise gehört er zu einer anderen Quelle. Geben Sie einen neuen Namen ein. Die vorhandene Datei blieb unverändert.",
    ),
    (
        "Its size and first contents match the lost disk, but no serial number confirms it. It could be a copy.",
        "Größe und erste Daten entsprechen dem verlorenen Laufwerk, aber keine Seriennummer bestätigt es. Es könnte eine Kopie sein.",
    ),
    (
        "Its size or contents differ from the lost disk, so the work does not continue. Plug in the original disk.",
        "Größe oder Inhalt weichen ab; die Arbeit wird nicht fortgesetzt. Schließen Sie das Originallaufwerk an.",
    ),
    (
        "Keep the source unchanged and report the message below.",
        "Quelle unverändert lassen und die folgende Meldung weitergeben.",
    ),
    (
        "Keep the source unchanged and review the message below.",
        "Quelle unverändert lassen und die folgende Meldung prüfen.",
    ),
    ("Kind", "Art"),
    ("Last", "Ende"),
    ("Mark", "Mark."),
    ("Mark by pattern", "Per Muster markieren"),
    (
        "Mark files with the space bar first.",
        "Markieren Sie zuerst Dateien mit der Leertaste.",
    ),
    ("Marks carried over", "Übernommene Markierungen"),
    (
        "Marks matching files in the current list. Example: *.py",
        "Markiert passende Dateien in der aktuellen Liste. Beispiel: *.py",
    ),
    ("Menu", "Menü"),
    ("Modified", "Geändert"),
    ("Name", "Name"),
    ("New disk connected", "Neues Laufwerk verbunden"),
    ("Newly marked files", "Neu markierte Dateien"),
    ("Next damage", "Näch. Sch."),
    ("No", "Nein"),
    (
        "No deleted files were found.",
        "Keine gelöschten Dateien gefunden.",
    ),
    (
        "No disks found. A disk appears here when you plug it in.",
        "Keine Laufwerke gefunden. Laufwerke erscheinen hier beim Anschließen.",
    ),
    (
        "No file matches the filter. Change it with F4.",
        "Keine Datei entspricht dem Filter. Ändern Sie ihn mit F4.",
    ),
    (
        "No partition table and no ext filesystem were found.",
        "Keine Partitionstabelle und kein ext-Dateisystem gefunden.",
    ),
    (
        "No record of when it was deleted.",
        "Kein Eintrag zum Löschzeitpunkt.",
    ),
    (
        "No results yet. Press F2 to scan.",
        "Noch keine Ergebnisse. Drücken Sie F2 zum Scannen.",
    ),
    (
        "No trace of deleted files in the journal or free space. Try another range or an earlier image if you have one.",
        "Keine Spur gelöschter Dateien im Journal oder freien Speicher. Probieren Sie einen anderen Bereich oder ein älteres Abbild.",
    ),
    ("No warnings.", "Keine Warnungen."),
    ("Not found", "Nicht gefunden"),
    (
        "Not scanned yet. Press F2 to scan.",
        "Noch nicht gescannt. Drücken Sie F2 zum Scannen.",
    ),
    ("Notes", "Hinweise"),
    ("Notes on the disk layout", "Hinweise zur Plattenstruktur"),
    ("OK", "OK"),
    (
        "Only files matching every condition are shown. Marks are kept. Dates: 2026-01-31 or 2026-01-31 09:30",
        "Nur Dateien, die alle Bedingungen erfüllen, erscheinen. Markierungen bleiben. Daten: 2026-01-31 oder 2026-01-31 09:30",
    ),
    ("Open", "Öffnen"),
    (
        "Open a disk or image on the left to list its partitions and free space here.",
        "Öffnen Sie links ein Laufwerk oder Abbild, um hier Partitionen und freien Speicher zu sehen.",
    ),
    (
        "Open a disk that is not listed by its path.",
        "Nicht gelistetes Laufwerk über seinen Pfad öffnen.",
    ),
    (
        "Open an image of a whole disk or of one partition.",
        "Abbild einer ganzen Platte oder einzelnen Partition öffnen.",
    ),
    ("Owner", "Eigentümer"),
    ("Owner uid", "Eigentümer-UID"),
    (
        "Part of a name, or a pattern like *.py, in every folder. n next, N previous",
        "Teil eines Namens oder Muster wie *.py in allen Ordnern. n weiter, N zurück",
    ),
    (
        "Part of it is in use. Enter lists its ranges.",
        "Ein Teil wird genutzt. Enter listet die Bereiche.",
    ),
    ("Path", "Pfad"),
    ("Preview", "Vorschau"),
    (
        "Progress saved by a full scan is kept. Nothing unread is mixed into the results.",
        "Der gespeicherte Fortschritt bleibt erhalten. Ungelesenes wird nicht beigemischt.",
    ),
    ("Quick scan", "Schnellscan"),
    ("Quick scan (estimate)", "Schnellscan (Schätz.)"),
    ("Quick scan finished", "Schnellscan beendet"),
    ("Quit", "Beenden"),
    ("Quit necrofs?", "necrofs beenden?"),
    (
        "Quit with F10, then run this command:",
        "Mit F10 beenden und dann diesen Befehl ausführen:",
    ),
    (
        "Quit with F10. In the Start menu, right-click Terminal and choose Run as administrator. Then run this command:",
        "Mit F10 beenden. Im Startmenü Terminal rechtsklicken und Als Administrator ausführen wählen. Dann diesen Befehl ausführen:",
    ),
    ("Range not available", "Bereich nicht verfügbar"),
    ("Ranges on the disk", "Bereiche auf der Platte"),
    ("Read back and verify", "Zurücklesen und prüfen"),
    (
        "Read directly and read-only. It is never mounted and nothing is written to it.",
        "Direkt und schreibgeschützt gelesen. Wird nie eingebunden oder beschrieben.",
    ),
    ("Read filesystem layout", "Dateisystemstruktur lesen"),
    ("Read journal blocks", "Journalblöcke lesen"),
    (
        "Reading a disk directly needs administrator permission.",
        "Direkter Laufwerkszugriff erfordert Administratorrechte.",
    ),
    (
        "Reading it needs administrator rights. Enter shows how.",
        "Lesen erfordert Administratorrechte. Enter zeigt wie.",
    ),
    (
        "Reading or writing failed.",
        "Lesen oder Schreiben fehlgeschlagen.",
    ),
    ("Reading the disk layout", "Plattenstruktur wird gelesen"),
    ("Reading the disk list...", "Laufwerksliste wird gelesen…"),
    ("Reading, read-only...", "Lese schreibgeschützt…"),
    (
        "Reads the journal, orphan maps, free space and the full source hash. Needed for recovery. Large ranges take long.",
        "Liest Journal, Waisentabellen, freien Speicher und Gesamt-Hash. Nötig für Rettung. Große Bereiche dauern lange.",
    ),
    (
        "Reads the journal, the filesystem's own change log. Skips free space and the full source hash. An estimate.",
        "Liest nur das Änderungsjournal des Dateisystems. Überspringt freien Speicher und Gesamt-Hash. Schätzung.",
    ),
    (
        "Reads the whole disk for filesystems its table does not list. Large disks take long.",
        "Liest die ganze Platte nach Dateisystemen außerhalb der Tabelle. Bei großen Platten langsam.",
    ),
    ("Ready", "Bereit"),
    ("Recover", "Retten"),
    ("Recover to:", "Ziel:"),
    ("Recovering", "Rettung"),
    (
        "Recovery failed. No result folder was created",
        "Rettung fehlgeschlagen. Kein Ergebnisordner erstellt",
    ),
    (
        "Recovery finished: all verified",
        "Rettung beendet: alles geprüft",
    ),
    (
        "Recovery finished: nothing verified",
        "Rettung beendet: nichts geprüft",
    ),
    (
        "Recovery finished: only some verified",
        "Rettung beendet: teilweise geprüft",
    ),
    (
        "Recovery was stopped. The unfinished folder was removed and nothing was produced.",
        "Rettung gestoppt. Der unfertige Ordner wurde entfernt und nichts ausgegeben.",
    ),
    ("Refresh", "Aktualisieren"),
    (
        "Refused: same storage as the source",
        "Abgelehnt: gleiches Medium wie Quelle",
    ),
    (
        "Report the message below.",
        "Bitte die folgende Meldung melden.",
    ),
    ("Rescue", "Retten"),
    ("Reverse", "Umkehren"),
    ("Run full scan", "Vollscan starten"),
    ("Same disk: continue", "Gleiche Platte: weiter"),
    ("Scan", "Scan"),
    ("Scan warnings", "Scan-Warnungen"),
    ("Search for orphan maps", "Waisentabellen suchen"),
    ("Search free space", "Freien Speicher durchsuchen"),
    ("Search the disk for ext", "Platte nach ext durchsuchen"),
    ("Searching the disk", "Platte wird durchsucht"),
    ("Show all", "Alle zeigen"),
    ("Show results", "Ergebnisse"),
    ("Size", "Größe"),
    ("Sort", "Sort."),
    ("Speed", "Tempo"),
    ("Start", "Starten"),
    ("Start full scan", "Vollscan starten"),
    ("Start recovery", "Rettung starten"),
    ("Starting...", "Startet…"),
    ("State", "Stat."),
    ("Stay", "Bleiben"),
    ("Stop", "Stopp"),
    (
        "Stop the current job and quit? An unfinished recovery folder is removed.",
        "Laufenden Auftrag stoppen und beenden? Ein unfertiger Rettungsordner wird entfernt.",
    ),
    (
        "Stop the current job? The source is not affected.",
        "Laufenden Auftrag stoppen? Die Quelle bleibt unverändert.",
    ),
    ("Stopping and cleaning up...", "Stoppt und räumt auf…"),
    (
        "Tab other panel · Enter choose · F1 help · F10 quit",
        "Tab Feld wechseln · Enter wählen · F1 Hilfe · F10 Ende",
    ),
    ("Target", "Ziel"),
    ("Text/hex", "Text/Hex"),
    (
        "That destination was refused. It overlaps the source, is already in use, or lacks space.",
        "Ziel abgelehnt: überschneidet sich mit der Quelle, wird genutzt oder hat zu wenig Platz.",
    ),
    (
        "That path was not found.",
        "Dieser Pfad wurde nicht gefunden.",
    ),
    (
        "The disk is connected again.",
        "Das Laufwerk ist wieder verbunden.",
    ),
    (
        "The disk is read directly, so nothing needs to be mounted. Leave the disk unmounted.",
        "Die Platte wird direkt ohne Einbinden gelesen. Lassen Sie sie ausgehängt.",
    ),
    (
        "The disk was disconnected. Plug it in again to continue.",
        "Das Laufwerk wurde getrennt. Schließen Sie es zum Fortsetzen wieder an.",
    ),
    (
        "The disk was disconnected. Plug it in again. It is checked before it is used.",
        "Das Laufwerk wurde getrennt. Nach dem Wiederanschließen wird es zuerst geprüft.",
    ),
    (
        "The job stopped on a program error. Do not use its result.",
        "Der Auftrag brach wegen eines Programmfehlers ab. Ergebnis nicht verwenden.",
    ),
    (
        "The new disk could not be checked",
        "Das neue Laufwerk konnte nicht geprüft werden",
    ),
    (
        "The owner must be a number.",
        "Der Eigentümer muss eine Zahl sein.",
    ),
    (
        "The scan catalog cannot be used.",
        "Der Scan-Katalog kann nicht verwendet werden.",
    ),
    ("The scan failed", "Scan fehlgeschlagen"),
    (
        "The scan reached a resource limit.",
        "Der Scan erreichte ein Ressourcenlimit.",
    ),
    (
        "The scan was stopped. The source is unchanged.",
        "Der Scan wurde gestoppt. Die Quelle blieb unverändert.",
    ),
    (
        "The source or the result failed a check.",
        "Quelle oder Ergebnis bestand die Prüfung nicht.",
    ),
    (
        "There is no Ext3/Ext4 filesystem here.",
        "Hier befindet sich kein Ext3/Ext4-Dateisystem.",
    ),
    (
        "This disk is in use, so it cannot be chosen.",
        "Dieses Laufwerk wird genutzt und kann nicht gewählt werden.",
    ),
    (
        "This file still exists. The entry is its content before it was overwritten.",
        "Diese Datei existiert noch. Dies ist ihr Inhalt vor dem Überschreiben.",
    ),
    (
        "This kind cannot be scanned yet.",
        "Dieser Typ kann noch nicht gescannt werden.",
    ),
    (
        "This kind of range is not supported. Only ext3 and ext4 can be scanned.",
        "Dieser Bereichstyp wird nicht unterstützt. Nur ext3 und ext4 sind scanbar.",
    ),
    (
        "This range cannot be opened",
        "Bereich kann nicht geöffnet werden",
    ),
    ("This step about", "Dieser Schritt etwa"),
    ("Time", "Zeit"),
    ("Timeline", "Zeitachse"),
    ("Timeline / files", "Zeitachse / Dateien"),
    ("Trace: where it came from", "Spur: Herkunft der Datei"),
    ("Transaction", "Transaktion"),
    ("Tree / flat list", "Baum / flache Liste"),
    ("Type a path", "Pfad eingeben"),
    (
        "Type the path of a disk or image that is not listed. It is opened read-only.",
        "Geben Sie den Pfad eines nicht gelisteten Laufwerks oder Abbilds ein (schreibgeschützt).",
    ),
    (
        "Unassigned space. Choose a range marked ext.",
        "Nicht zugeordneter Speicher. Wählen Sie einen ext-Bereich.",
    ),
    ("Unmark", "Leeren"),
    ("Unmark by pattern", "Per Muster abwählen"),
    ("Unmarked files", "Markierung entfernt"),
    (
        "Unmarks matching files in the current list. Example: *.tmp",
        "Entfernt Markierungen passender Dateien in der Liste. Beispiel: *.tmp",
    ),
    (
        "Unmount it, then choose it again. Scanning never needs a mount.",
        "Hängen Sie es aus und wählen Sie es erneut. Scannen erfordert nie ein Einhängen.",
    ),
    ("Unreadable ranges", "Unlesbare Bereiche"),
    (
        "Verified means consistent with the disk's records. Compare with any hashes kept from before the deletion. The source was the same before and after.",
        "Geprüft heißt konsistent mit den Datenträgerdaten. Mit Hashes vor dem Löschen abgleichen. Quelle war vorher und nachher gleich.",
    ),
    ("View", "Zeigen"),
    (
        "WARNING: bytes changed since the scan",
        "WARNUNG: Bytes seit dem Scan verändert",
    ),
    ("Warnings", "Warnungen"),
    ("Write recovered files", "Gerettete Dateien schreiben"),
    (
        "You do not have permission to read this.",
        "Keine Leseberechtigung.",
    ),
    (
        "Your marks carry over to the full scan.",
        "Ihre Markierungen werden in den Vollscan übernommen.",
    ),
    ("all files", "alle Dateien"),
    (
        "another file with this number",
        "andere Datei mit dieser Nummer",
    ),
    ("bad checksums", "falsche Prüfsummen"),
    ("block copies", "Blockkopien"),
    ("bytes", "Bytes"),
    (
        "c back to results · Enter choose",
        "c zurück zu Ergebnissen · Enter wählen",
    ),
    ("carved", "Freisp."),
    ("checksum bad", "Prüfsumme falsch"),
    ("checksum ok", "Prüfsumme ok"),
    ("committed", "geschrieben"),
    (
        "confirmed by a directory record before deletion",
        "durch Verzeichniseintrag vor dem Löschen bestätigt",
    ),
    ("deleted", "gelöscht"),
    ("deletion time unknown", "Löschzeitpunkt unbekannt"),
    ("denied", "verweig."),
    ("disconnected ", "getrennt "),
    ("encrypt", "verschl."),
    ("estimated from traces", "aus Spuren geschätzt"),
    ("estimated size", "geschätzte Größe"),
    ("files", "Dateien"),
    ("filter on, shown", "Filter an, gezeigt"),
    ("folder", "Ordner"),
    ("found", "gefund."),
    ("found range", "gefundener Bereich"),
    ("free", "frei"),
    ("unused", "frei"),
    ("free space contents", "Inhalt des freien Speichers"),
    ("in use", "belegt"),
    ("journal", "Journal"),
    ("journal block", "Journalblock"),
    ("largest or latest first", "größte oder neueste zuerst"),
    ("marked", "mark."),
    ("modified", "geändert"),
    ("needs", "nötig"),
    ("new", "neu"),
    ("no", "nein"),
    ("no checksum", "keine Prüfsumme"),
    ("none", "keine"),
    (
        "none yet. Choose a disk or an image file.",
        "keine. Wählen Sie ein Laufwerk oder Abbild.",
    ),
    ("not committed", "nicht geschrieben"),
    ("opened read-only ", "schreibgeschützt geöffnet "),
    ("orphan", "Waisen"),
    ("orphan map", "Waisentabelle"),
    ("part", "teil"),
    ("partial", "teilweise"),
    (
        "partial: some ranges were reused or not found",
        "teilweise: Bereiche wiederverwendet oder nicht gefunden",
    ),
    ("partition", "Partition"),
    ("processed", "erledigt"),
    ("recorded size", "vermerkte Größe"),
    ("same bytes as the scan", "gleiche Bytes wie beim Scan"),
    ("start", "Start"),
    (
        "stopping the current job",
        "laufender Auftrag wird gestoppt",
    ),
    (
        "temporary: the original name was not found",
        "vorläufig: Originalname wurde nicht gefunden",
    ),
    ("tier", "Beweisstufe"),
    ("tx", "Tx"),
    ("unknown", "unbek."),
    ("unknown model", "Modell unbekannt"),
    ("unver", "ungep"),
    ("unverified", "ungeprüft"),
    (
        "unverified: not enough evidence for the original content",
        "ungeprüft: zu wenig Nachweis für den Originalinhalt",
    ),
    ("up", "hoch"),
    ("verif", "gepr."),
    ("verified", "geprüft"),
    (
        "verified: deletion record, blocks and format all pass",
        "geprüft: Löschsatz, Blöcke und Format bestehen Prüfung",
    ),
    ("warnings", "Warn."),
    ("whole", "gesamt"),
    (
        "write a date like 2026-01-31.",
        "Datum wie 2026-01-31 eingeben.",
    ),
    ("zeros", "nullen"),
    ("zeros only", "nur Nullen"),
    (
        "zeros: every byte reads as zero, possibly trimmed",
        "Nullen: jedes Byte ist null, evtl. getrimmt",
    ),
    ("■ Damaged ranges", "■ Beschädigte Bereiche"),
    ("■ Deletion", "■ Löschung"),
    ("■ File", "■ Datei"),
    (
        "■ Location: file block → disk block",
        "■ Ort: Dateiblock → Plattenblock",
    ),
    (
        "■ Location: file cluster → disk cluster",
        "■ Ort: Dateicluster → Plattencluster",
    ),
    ("■ How the file was found", "■ Wie die Datei gefunden wurde"),
    (
        "The deleted entry records where all of its clusters were. Nothing records whether they still hold its bytes.",
        "Der gelöschte Eintrag vermerkt alle Cluster. Ob seine Daten noch dort liegen, ist nicht protokolliert.",
    ),
    (
        "Only the first cluster is recorded. The others are assumed to follow it. This is a guess.",
        "Nur der erste Cluster ist vermerkt. Die übrigen werden direkt dahinter angenommen (Vermutung).",
    ),
    (
        "FAT and exFAT keep no journal and no deletion time, so no file is verified.",
        "FAT und exFAT haben weder Journal noch Löschzeit; keine Datei gilt als geprüft.",
    ),
    (
        "clusters assumed to be consecutive",
        "Cluster als fortlaufend angenommen",
    ),
    (
        "cluster chain left in the FAT, not confirmed",
        "Clusterkette in der FAT erhalten, unbestätigt",
    ),
    (
        "stored in one piece, as the entry records",
        "zusammenhängend gespeichert laut Eintrag",
    ),
    (
        "listed in a deleted folder",
        "in gelöschtem Ordner verzeichnet",
    ),
    (
        "some clusters now belong to a live file",
        "einige Cluster gehören jetzt zu einer aktiven Datei",
    ),
    (
        "some clusters are marked in use",
        "einige Cluster sind als belegt markiert",
    ),
    (
        "the FAT copies differ along its chain",
        "die FAT-Kopien unterscheiden sich entlang der Kette",
    ),
    (
        "time stored without a time zone, shown as UTC",
        "Zeit ohne Zeitzone gespeichert, als UTC angezeigt",
    ),
    (
        "the end was never written and reads as zeros",
        "das Ende wurde nie beschrieben und liefert Nullen",
    ),
    (
        "the clusters run past the end of the volume",
        "die Cluster reichen über das Volume-Ende hinaus",
    ),
    ("Now used by:", "Jetzt genutzt von:"),
    ("■ Name evidence", "■ Namensnachweis"),
    ("■ Older copies of", "■ Ältere Kopien von"),
    (
        "■ Other results for this number or path",
        "■ Weitere Treffer für Nummer oder Pfad",
    ),
    (
        "■ Ranges filled with zeros",
        "■ Mit Nullen gefüllte Bereiche",
    ),
    ("■ Related warnings", "■ Zugehörige Warnungen"),
    (
        "Open a disk or image first.",
        "Öffnen Sie zuerst ein Laufwerk oder Abbild.",
    ),
    (
        "Cannot open partition editor",
        "Partitionseditor kann nicht geöffnet werden",
    ),
    ("Partition editor", "Partitionseditor"),
    ("pending", "vorgem."),
    ("No.", "Nr."),
    ("Diff", "Änd."),
    ("Start LBA", "Start-LBA"),
    ("Type", "Typ"),
    ("free space", "freier Speicher"),
    ("primary", "primär"),
    ("backup", "Backup"),
    ("No partition table", "Keine Partitionstabelle"),
    (
        "Staged changes stay in memory until w. Writes go to disk only (kernel not notified).",
        "Vorgemerkte Änderungen bleiben bis w im Speicher. Schreibt nur auf die Platte (Kernel nicht informiert).",
    ),
    (
        "u undo · U discard · w write · Esc close",
        "u rückg. · U verwerfen · w schreiben · Esc schließen",
    ),
    ("Init", "Init"),
    ("Add", "Neu"),
    ("Del", "Lösch"),
    ("Edit", "Änd."),
    ("Grow", "Vergr"),
    ("Undo", "Rückg"),
    ("Write", "Schr."),
    ("+ ADD", "+ NEU"),
    ("- DEL", "- LÖSCH"),
    ("~ EDIT", "~ ÄND."),
    ("^ GROW", "^ VERGR"),
    ("! INIT GPT", "! INIT GPT"),
    ("! INIT MBR", "! INIT MBR"),
    ("↺ REPAIR", "↺ REPAR"),
    ("+ RECOVER", "+ RETTEN"),
    ("Linux filesystem", "Linux-Dateisystem"),
    ("EFI System Partition", "EFI-Systempartition"),
    (
        "Windows (NTFS / FAT / exFAT)",
        "Windows (NTFS / FAT / exFAT)",
    ),
    ("Apple APFS", "Apple APFS"),
    ("Apple HFS+", "Apple HFS+"),
    ("Linux swap", "Linux-Swap"),
    (
        "Undid last staged change.",
        "Letzte vorgemerkte Änderung rückgängig gemacht.",
    ),
    ("Nothing to undo.", "Nichts rückgängig zu machen."),
    (
        "Discarded all staged changes.",
        "Alle vorgemerkten Änderungen verworfen.",
    ),
    (
        "Discard staged partition changes?",
        "Vorgemerkte Partitionsänderungen verwerfen?",
    ),
    (
        "Nothing has been written to disk yet.",
        "Es wurde noch nichts auf die Platte geschrieben.",
    ),
    ("Discard", "Verwerfen"),
    ("Unsaved changes", "Ungespeicherte Änderungen"),
    ("Initialize disk", "Laufwerk initialisieren"),
    (
        "All existing partition entries will be cleared (staged until write).",
        "Alle vorhandenen Partitionseinträge werden gelöscht (vorgemerkt bis zum Schreiben).",
    ),
    (
        "Recommended UEFI table with primary and backup copies.",
        "Empfohlene UEFI-Tabelle mit Primär- und Sicherungskopie.",
    ),
    (
        "Legacy PC table (4 primary slots, clears stale GPT headers).",
        "Alte PC-Tabelle (4 primäre Plätze, löscht alte GPT-Header).",
    ),
    ("Stage init", "Init vormerken"),
    (
        "No partition table yet. Press i to initialize GPT or MBR.",
        "Noch keine Partitionstabelle. Drücken Sie i für GPT oder MBR.",
    ),
    (
        "No free space available.",
        "Kein freier Speicher verfügbar.",
    ),
    ("Start (bytes or lba:N)", "Start (Bytes oder lba:N)"),
    ("Size (bytes or max)", "Größe (Bytes oder max)"),
    ("GPT name", "GPT-Name"),
    ("Flags", "Flags"),
    ("Bootable / active", "Bootfähig / aktiv"),
    ("Stage add", "Hinzufügen vormerken"),
    ("Add partition", "Partition hinzufügen"),
    (
        "Select an active partition row to delete.",
        "Wählen Sie eine aktive Partition zum Löschen.",
    ),
    (
        "Staged delete for partition",
        "Löschen vorgemerkt für Partition",
    ),
    (
        "Cannot delete partition",
        "Partition kann nicht gelöscht werden",
    ),
    (
        "Select an active partition row to edit.",
        "Wählen Sie eine aktive Partition zum Bearbeiten.",
    ),
    ("Stage edit", "Änderung vormerken"),
    ("Edit partition", "Partition bearbeiten"),
    (
        "Select an active partition row to grow.",
        "Wählen Sie eine aktive Partition zum Vergrößern.",
    ),
    (
        "Cannot grow partition",
        "Partition kann nicht vergrößert werden",
    ),
    (
        "No contiguous trailing free space after this partition.",
        "Kein zusammenhängender freier Speicher hinter dieser Partition.",
    ),
    ("Current size", "Aktuelle Größe"),
    (
        "Filesystem resize (e.g. resize2fs, ntfsresize) is a separate OS step.",
        "Dateisystem-Größenänderung (z. B. resize2fs, ntfsresize) ist ein eigener OS-Schritt.",
    ),
    ("New size (bytes or max)", "Neue Größe (Bytes oder max)"),
    ("Stage grow", "Vergr. vormerken"),
    ("Grow partition", "Partition vergrößern"),
    (
        "Repair damaged GPT header/table",
        "Beschädigten GPT-Header/-Tabelle reparieren",
    ),
    (
        "Rebuilds the damaged copy from the valid GPT copy.",
        "Stellt die beschädigte Kopie aus der gültigen GPT-Kopie wieder her.",
    ),
    (
        "Recover filesystems from free space",
        "Dateisysteme im freien Speicher retten",
    ),
    (
        "No recoverable filesystems found in unallocated space.",
        "Keine rettbaren Dateisysteme im freien Speicher gefunden.",
    ),
    ("Stage recovery", "Rettung vormerken"),
    ("Repair / Recover table", "Tabelle reparieren / retten"),
    (
        "No staged changes to write.",
        "Keine vorgemerkten Änderungen zum Schreiben.",
    ),
    ("Write refused", "Schreiben verweigert"),
    (
        "Confirm partition table write (disk only; kernel not notified)",
        "Schreiben der Partitionstabelle bestätigen (nur Platte; Kernel nicht informiert)",
    ),
    ("Auto backup", "Auto-Backup"),
    (
        "Type exact target name to confirm",
        "Exakten Zielnamen zur Bestätigung eingeben",
    ),
    ("Confirm", "Bestätigen"),
    ("Write to disk", "Auf Platte schreiben"),
    ("Apply & Write", "Anwenden & Schreiben"),
    (
        "Staged fresh GPT initialization.",
        "Neue GPT-Initialisierung vorgemerkt.",
    ),
    (
        "Staged fresh MBR initialization.",
        "Neue MBR-Initialisierung vorgemerkt.",
    ),
    ("Cannot initialize disk", "Laufwerk nicht initialisierbar"),
    ("Staged new partition", "Neue Partition vorgemerkt"),
    ("Cannot add partition", "Partition nicht hinzufügbar"),
    ("Invalid input", "Ungültige Eingabe"),
    (
        "Staged edit for partition",
        "Änderung vorgemerkt für Partition",
    ),
    ("Cannot edit partition", "Partition nicht bearbeitbar"),
    (
        "Staged grow for partition",
        "Vergrößerung vorgemerkt für Partition",
    ),
    ("Staged GPT repair.", "GPT-Reparatur vorgemerkt."),
    ("Cannot repair GPT", "GPT nicht reparierbar"),
    (
        "Staged recovered partitions:",
        "Gerettete Partitionen vorgemerkt:",
    ),
    ("No partitions recovered", "Keine Partitionen gerettet"),
    (
        "Confirmation did not match",
        "Bestätigung stimmte nicht überein",
    ),
    (
        "No bytes were written. Exact text required",
        "Keine Bytes geschrieben. Exakter Text erforderlich",
    ),
    (
        "Partition table written successfully.",
        "Partitionstabelle erfolgreich geschrieben.",
    ),
    ("Bytes written", "Geschriebene Bytes"),
    ("Backup saved", "Backup gespeichert"),
    (
        "Partition table written to disk only. The OS kernel was not notified; re-plug the disk or run your OS partition reload tool (e.g. partprobe) if you want the OS to see the new layout.",
        "Tabelle nur auf die Platte geschrieben. Kernel nicht informiert; neu anschließen oder OS-Werkzeug (z. B. partprobe) ausführen.",
    ),
    ("Write complete", "Schreiben abgeschlossen"),
    ("Write failed", "Schreiben fehlgeschlagen"),
    ("↔ RESIZE", "↔ GRÖSSE"),
    (
        "Select an active partition row to resize.",
        "Wählen Sie eine aktive Partition zur Größenänderung.",
    ),
    ("Cannot resize partition", "Größenänderung fehlgeschlagen"),
    ("Filesystem", "Dateisystem"),
    (
        "Shrinking relocates tail data first; growing expands the table first.",
        "Verkleinern verschiebt Enddaten zuerst; Vergrößern erweitert zuerst die Tabelle.",
    ),
    (
        "Target size (MiB/GiB/bytes/min/max)",
        "Zielgröße (MiB/GiB/Bytes/min/max)",
    ),
    ("Stage resize", "Größe vormerken"),
    ("Resize partition", "Partition anpassen"),
    (
        "Staged resize for partition",
        "Größenänderung vorgemerkt für Partition",
    ),
    ("Resize", "Größe"),
    (
        "Select a local file on the right side first.",
        "Wählen Sie zuerst rechts eine lokale Datei.",
    ),
    (
        "Cannot copy file to disk",
        "Datei kann nicht auf die Platte kopiert werden",
    ),
    (
        "Copy local file to disk",
        "Lokale Datei auf Platte kopieren",
    ),
    ("Source file", "Quelldatei"),
    ("Allocated units", "Belegte Einheiten"),
    (
        "Overwrites existing file!",
        "Überschreibt vorhandene Datei!",
    ),
    (
        "Disk-only write: the OS kernel is not notified.",
        "Nur Plattenschreibzugriff: der OS-Kernel wird nicht informiert.",
    ),
    (
        "Type the exact filename below to confirm:",
        "Geben Sie unten den exakten Dateinamen zur Bestätigung ein:",
    ),
    ("Confirm name", "Namen bestätigen"),
    (
        "Typed filename does not match. Nothing was written.",
        "Eingegebener Dateiname stimmt nicht überein. Nichts geschrieben.",
    ),
    ("Copy to disk failed", "Kopieren auf Platte fehlgeschlagen"),
    ("Copied to disk.", "Auf Platte kopiert."),
    (
        "F5 recover · P copy file to disk",
        "F5 retten · P Datei auf Platte kopieren",
    ),
    ("health:OK", "OK"),
    ("health:WARN", "WARN"),
    ("health:CRIT", "KRIT"),
    (
        "A new check found no problems.",
        "Eine erneute Prüfung fand keine Probleme.",
    ),
    (
        "A new check still finds problems.",
        "Eine erneute Prüfung findet weiterhin Probleme.",
    ),
    (
        "A new file holds a copy of every byte. Scan the copy instead of a failing disk.",
        "Eine neue Datei enthält eine Kopie jedes Bytes. Scannen Sie die Kopie statt einer defekten Platte.",
    ),
    ("AFF4", "AFF4"),
    ("Accessed", "Zugriff"),
    (
        "Auto-expand grows the last partition onto a larger target. Auto-shrink fits it onto a smaller one when the data fits. New UUIDs keeps the two disks apart.",
        "Auto-Erweitern dehnt die letzte Partition auf ein größeres Ziel aus. Auto-Verkleinern passt sie auf ein kleineres an, wenn die Daten passen. Neue UUIDs trennen beide Platten.",
    ),
    ("Bus", "Bus"),
    (
        "Byte for byte. Every tool can read it.",
        "Byte für Byte. Von jedem Werkzeug lesbar.",
    ),
    ("Changed", "Geändert (Meta)"),
    ("Check integrity", "Integrität prüfen"),
    ("Checking integrity", "Integrität wird geprüft"),
    ("Choose a disk first.", "Wählen Sie zuerst ein Laufwerk."),
    (
        "Choose a range on the right first, then press k.",
        "Wählen Sie zuerst rechts einen Bereich und drücken Sie k.",
    ),
    (
        "Choose where the image goes and its format. Keep it off the source disk.",
        "Wählen Sie Zielort und Format des Abbilds. Nicht auf der Quellplatte speichern.",
    ),
    ("Clone finished", "Klonen beendet"),
    ("Clone now", "Jetzt klonen"),
    (
        "Clone to another disk or image file",
        "Auf anderes Laufwerk oder Abbild klonen",
    ),
    ("Cloning", "Klonen"),
    ("Compressed size", "Komprimierte Größe"),
    (
        "Compressed while copying, so free space takes almost no room.",
        "Beim Kopieren komprimiert; freier Speicher braucht kaum Platz.",
    ),
    ("Confirm the clone", "Klonen bestätigen"),
    (
        "Copies the whole source onto an existing disk or file. Everything on the target is replaced.",
        "Kopiert die gesamte Quelle auf ein vorhandenes Laufwerk oder eine Datei. Alles auf dem Ziel wird ersetzt.",
    ),
    ("Copy", "Kopieren"),
    (
        "Copy the files you need first, then use the repair tool of the operating system.",
        "Kopieren Sie zuerst wichtige Dateien und nutzen Sie dann das OS-Reparaturwerkzeug.",
    ),
    ("Copy the source", "Quelle kopieren"),
    ("Created", "Erstellt"),
    ("Details", "Details"),
    ("Disk health", "Laufwerkszustand"),
    ("E01 (EWF)", "E01 (EWF)"),
    ("Engine advice", "Hinweis der Engine"),
    ("Ent.", "Ent."),
    (
        "Every read can wear a failing disk further. Image it once, then scan the image.",
        "Jedes Lesen belastet eine defekte Platte weiter. Einmal ein Abbild erstellen, dann das Abbild scannen.",
    ),
    (
        "Everything on this target is replaced:",
        "Alles auf diesem Ziel wird ersetzt:",
    ),
    (
        "Failing. Make an image before scanning.",
        "Defektgefahr. Vor dem Scan ein Abbild erstellen.",
    ),
    ("Forensic columns", "Forensik-Spalten"),
    ("Forensic columns off.", "Forensik-Spalten aus."),
    (
        "Forensic columns: entropy, MIME type, flags, and hashes below.",
        "Forensik-Spalten: Entropie, MIME-Typ, Flags und Hashes unten.",
    ),
    (
        "Forensic container of compressed chunks. Cannot be split.",
        "Forensik-Container mit komprimierten Blöcken. Nicht teilbar.",
    ),
    (
        "Forensic format with its own MD5 and SHA-1. Can be split.",
        "Forensik-Format mit eigenem MD5 und SHA-1. Teilbar.",
    ),
    ("Format", "Format"),
    (
        "Healthy. The disk reports no warning signs.",
        "Gesund. Das Laufwerk meldet keine Warnzeichen.",
    ),
    ("Image", "Abbild"),
    ("Image created", "Abbild erstellt"),
    ("Image or clone", "Abbild oder klonen"),
    ("Imaging failed", "Abbild fehlgeschlagen"),
    (
        "Imaging was stopped. A partial file may remain where the image was going.",
        "Abbilderstellung gestoppt. Eine Teildatei kann am Ziel verbleiben.",
    ),
    ("Integrity check", "Integritätsprüfung"),
    ("Life left", "Restlebensdauer"),
    ("Life used", "Abnutzung"),
    (
        "Make a raw image of it with g, then work on the raw image.",
        "Erstellen Sie mit g ein Rohabbild und arbeiten Sie damit weiter.",
    ),
    ("Make an image", "Abbild erstellen"),
    ("Make an image before scanning", "Vor Scan Abbild erstellen"),
    ("Make an image file", "Abbilddatei erstellen"),
    (
        "Make an image with g and work on the image, or use the disk from another computer.",
        "Mit g ein Abbild erstellen oder das Laufwerk an einem anderen Rechner prüfen.",
    ),
    ("Making an image", "Abbild wird erstellt"),
    ("Media", "Medium"),
    ("Media errors", "Medienfehler"),
    ("Model", "Modell"),
    (
        "More problems, not shown:",
        "Weitere, nicht angezeigte Probleme:",
    ),
    ("Next", "Weiter"),
    (
        "No health data. The disk or its connection does not report it.",
        "Keine Zustandsdaten. Laufwerk oder Adapter meldet keine.",
    ),
    (
        "No integrity problems were found.",
        "Keine Integritätsprobleme gefunden.",
    ),
    (
        "No problem here can be repaired safely.",
        "Kein Problem hier kann sicher repariert werden.",
    ),
    ("Nothing was repaired", "Nichts repariert"),
    (
        "Nothing was written. R repairs what can be repaired safely, after you type the file name.",
        "Nichts geschrieben. R repariert sichere Punkte nach Eingabe des Dateinamens.",
    ),
    ("Options", "Optionen"),
    ("Output", "Ausgabe"),
    ("Pending sectors", "Schwebende Sektoren"),
    ("Plan the clone", "Klonen planen"),
    ("Planned repairs:", "Geplante Reparaturen:"),
    ("Planned resize", "Geplante Größenänderung"),
    ("Planning the clone", "Klonen wird geplant"),
    ("Power cycles", "Einschaltzyklen"),
    ("Power-on hours", "Betriebsstunden"),
    ("Problems found", "Gefundene Probleme"),
    ("Raw (.img)", "Roh (.img)"),
    ("Raw + zstd (.img.zst)", "Roh + zstd (.img.zst)"),
    (
        "Reading the health of the disk...",
        "Laufwerkszustand wird gelesen…",
    ),
    ("Reallocated sectors", "Neu zugewiesene Sektoren"),
    (
        "Reasons reported by the disk:",
        "Vom Laufwerk gemeldete Gründe:",
    ),
    ("Repair (R)", "Reparieren (R)"),
    ("Repair finished", "Reparatur beendet"),
    (
        "Repair finished, problems remain",
        "Reparatur beendet, Probleme offen",
    ),
    ("Repair in place", "Vor Ort reparieren"),
    ("Repair is not offered", "Reparatur nicht angeboten"),
    ("Repairing", "Repariert"),
    ("Serial", "Seriennummer"),
    ("Source size", "Quellgröße"),
    ("Spare", "Reserve"),
    ("Split size", "Teilgröße"),
    (
        "Split size: write a number of bytes such as 4GiB.",
        "Teilgröße: geben Sie eine Größe wie 4GiB an.",
    ),
    (
        "Split: empty for one file, or a size such as 4GiB. Used blocks only skips free space of clean ext, FAT, exFAT, NTFS and HFS+ volumes.",
        "Teilen: leer für eine Datei oder z. B. 4GiB. Nur belegte Blöcke überspringt freien Speicher sauberer ext-, FAT-, exFAT-, NTFS- und HFS+-Volumes.",
    ),
    ("Start imaging", "Abbild starten"),
    ("Temperature", "Temperatur"),
    (
        "That file already exists. Choose a new name.",
        "Diese Datei existiert bereits. Wählen Sie einen anderen Namen.",
    ),
    (
        "The SHA-256 is of the source bytes. Keep it to show later that the image is unchanged.",
        "Dieser SHA-256 gehört zu den Quellbytes. Bewahren Sie ihn als Nachweis auf.",
    ),
    ("The check failed", "Prüfung fehlgeschlagen"),
    (
        "The clone cannot be planned",
        "Klonen kann nicht geplant werden",
    ),
    ("The clone failed", "Klonen fehlgeschlagen"),
    (
        "The file's own dates: FROM, FROM..BEFORE or ..BEFORE",
        "Dateidaten: AB, AB..VOR oder ..VOR",
    ),
    (
        "The health of this disk was not read. Image files have none.",
        "Der Zustand dieses Laufwerks wurde nicht gelesen. Abbilddateien haben keinen.",
    ),
    ("The repair failed", "Reparatur fehlgeschlagen"),
    ("The source is only read.", "Die Quelle wird nur gelesen."),
    (
        "The target must differ from the source.",
        "Das Ziel muss sich von der Quelle unterscheiden.",
    ),
    (
        "This disk holds the running system, so nothing is written to it.",
        "Dieses Laufwerk enthält das laufende System; nichts wird geschrieben.",
    ),
    (
        "This is a virtual disk or forensic container, which necrofs only reads.",
        "Dies ist ein virtuelles Laufwerk oder Forensik-Container (nur lesend).",
    ),
    (
        "This step cannot be stopped safely. Wait for it to finish.",
        "Dieser Schritt kann nicht sicher gestoppt werden. Bitte warten.",
    ),
    (
        "This target cannot be repaired",
        "Dieses Ziel kann nicht repariert werden",
    ),
    (
        "Type the disk or image file that receives the copy.",
        "Geben Sie das Laufwerk oder Abbild für die Kopie ein.",
    ),
    (
        "Type the disk or image file that receives the copy. It must already exist.",
        "Geben Sie das Ziellaufwerk oder Abbild ein. Es muss bereits existieren.",
    ),
    (
        "Type where the image goes.",
        "Geben Sie den Speicherort des Abbilds ein.",
    ),
    ("Uncorrectable sectors", "Nicht korrigierbare Sektoren"),
    ("Unsafe shutdowns", "Unsaubere Abschaltungen"),
    ("Verified SHA-256", "Geprüftes SHA-256"),
    (
        "Warning signs. Copy what matters soon.",
        "Warnzeichen. Wichtige Daten bald kopieren.",
    ),
    (
        "Writing. Do not unplug the disk.",
        "Schreibt. Laufwerk nicht abziehen.",
    ),
    ("Written (TBW)", "Geschrieben (TBW)"),
    ("auto-expand", "auto-erweitern"),
    ("auto-shrink", "auto-verkleinern"),
    ("can be repaired", "reparierbar"),
    ("cannot be repaired safely", "nicht sicher reparierbar"),
    ("copied", "kopiert"),
    ("error", "Fehler"),
    ("info", "Info"),
    (
        "necrofs only inspects this kind of filesystem. It does not repair it.",
        "necrofs prüft dieses Dateisystem nur, repariert es aber nicht.",
    ),
    ("new UUIDs", "neue UUIDs"),
    ("repairable", "reparierbar"),
    ("saved", "gespart"),
    ("skipped free space", "freier Speicher übersprungen"),
    ("threshold", "Schwelle"),
    ("used blocks only", "nur belegte Blöcke"),
    ("warning", "Warnung"),
    // v1.0.0: ZFS, ISO 9660, UDF, SquashFS
    ("Check ZFS candidates", "ZFS-Kandidaten prüfen"),
    ("Read ISO 9660 files", "ISO-9660-Dateien lesen"),
    ("Read UDF files", "UDF-Dateien lesen"),
    ("Read SquashFS files", "SquashFS-Dateien lesen"),
    // v1.0.0: Partition formatter
    ("! FORMAT", "! FORMAT"),
    (
        "Select an active partition row to format.",
        "Wählen Sie eine aktive Partition zum Formatieren.",
    ),
    ("Format partition", "Partition formatieren"),
    (
        "Formatting erases all data inside this partition (staged until write).",
        "Formatieren löscht alle Daten dieser Partition (vorgemerkt bis zum Schreiben).",
    ),
    ("Partition", "Partition"),
    ("Volume label (optional)", "Volumename (optional)"),
    ("Stage format", "Format vormerken"),
    (
        "Staged format for partition",
        "Formatieren vorgemerkt für Partition",
    ),
    (
        "Cannot format partition",
        "Partition kann nicht formatiert werden",
    ),
    ("part:Format", "Format"),
    // v1.0.0: Unlock, diff, OS artifacts
    (
        "Unlock encrypted volume",
        "Verschlüsseltes Volume entsperren",
    ),
    ("Diff against image", "Mit Abbild vergleichen"),
    ("Forensic artifacts", "Forensische Artefakte"),
    (
        "Encrypted volume. Press U to unlock read-only.",
        "Verschlüsseltes Volume. Mit U schreibgeschützt entsperren.",
    ),
    ("Unlocking encrypted volume", "Volume wird entsperrt"),
    ("Comparing images", "Abbilder werden verglichen"),
    ("Extracting OS artifacts", "OS-Artefakte werden extrahiert"),
    (
        "Choose an encrypted region on the right first, then press U.",
        "Wählen Sie rechts zuerst einen verschlüsselten Bereich und drücken Sie U.",
    ),
    (
        "Read-only unlock in memory. Your key is masked and never saved or logged.",
        "Schreibgeschütztes Entsperren im Speicher. Der Schlüssel wird maskiert und nie gespeichert.",
    ),
    (
        "Enter the 48-digit BitLocker recovery password.",
        "Geben Sie das 48-stellige BitLocker-Wiederherstellungskennwort ein.",
    ),
    (
        "Enter the LUKS passphrase.",
        "Geben Sie die LUKS-Passphrase ein.",
    ),
    ("Recovery key", "Wiederherstellungsschlüssel"),
    ("Passphrase", "Passphrase"),
    ("Unlock", "Entsperren"),
    (
        "Type a passphrase or recovery key.",
        "Geben Sie eine Passphrase oder einen Wiederherstellungsschlüssel ein.",
    ),
    (
        "Unlock failed. Check your key and try again.",
        "Entsperren fehlgeschlagen. Schlüssel prüfen und erneut versuchen.",
    ),
    (
        "Diff against earlier image",
        "Mit früherem Abbild vergleichen",
    ),
    ("After (current)", "Nachher (aktuell)"),
    (
        "Enter the path of the earlier (before) disk or image. Both are opened read-only.",
        "Pfad des früheren (Vorher-)Laufwerks oder -Abbilds eingeben. Beide werden schreibgeschützt geöffnet.",
    ),
    ("Before image", "Vorher-Abbild"),
    ("Compare", "Vergleichen"),
    (
        "Type the path of the before image.",
        "Geben Sie den Pfad des Vorher-Abbilds ein.",
    ),
    ("Diff failed", "Vergleich fehlgeschlagen"),
    ("Diff report", "Vergleichsbericht"),
    ("Before", "Vorher"),
    ("After", "Nachher"),
    ("Ransomware suspect", "Ransomware-Verdacht"),
    ("Deleted", "Gelöscht"),
    ("Renamed", "Umbenannt"),
    (
        "No file differences found.",
        "Keine Dateiunterschiede gefunden.",
    ),
    (
        "Artifact extraction failed",
        "Artefakt-Extraktion fehlgeschlagen",
    ),
    (
        "No forensic OS artifacts were found.",
        "Keine forensischen OS-Artefakte gefunden.",
    ),
    ("SQLite databases", "SQLite-Datenbanken"),
    ("Windows shortcuts (.lnk)", "Windows-Verknüpfungen (.lnk)"),
    ("Windows Prefetch (.pf)", "Windows Prefetch (.pf)"),
    (
        "Windows Event Logs (.evtx)",
        "Windows-Ereignisprotokolle (.evtx)",
    ),
    ("Registry hives", "Registrierungsstrukturen"),
    (
        "Zone.Identifier (mark-of-the-web)",
        "Zone.Identifier (Download-Herkunft)",
    ),
    ("macOS com.apple.quarantine", "macOS com.apple.quarantine"),
    ("Edit volume metadata", "Volumen-Metadaten bearbeiten"),
    ("Cannot read metadata", "Metadaten nicht lesbar"),
    ("Volume metadata", "Volumen-Metadaten"),
    (
        "Metadata changes are written to disk only. The OS kernel is not notified.",
        "Änderungen werden nur auf den Datenträger geschrieben. Der Kernel wird nicht benachrichtigt.",
    ),
    ("Label", "Bezeichnung"),
    ("UUID / Serial", "UUID / Seriennr."),
    ("GPT Partition Name", "GPT-Partitionsname"),
    ("Dirty flag", "Dirty-Flag"),
    ("Clear dirty flag", "Dirty-Flag löschen"),
    ("Preview (dry-run)", "Vorschau (Probelauf)"),
    ("Confirm metadata edit", "Metadatenänderung bestätigen"),
    (
        "Type the exact filename to write metadata to disk only:",
        "Exakten Dateinamen eingeben, um nur auf den Datenträger zu schreiben:",
    ),
    ("Filename", "Dateiname"),
    (
        "Metadata preview (0 bytes written)",
        "Metadatenvorschau (0 Bytes geschrieben)",
    ),
    (
        "Metadata updated on disk only",
        "Metadaten nur auf Datenträger geändert",
    ),
    (
        "Filename did not match; metadata was not modified.",
        "Dateiname stimmt nicht überein; keine Änderung.",
    ),
    (
        "No metadata fields changed.",
        "Keine Metadatenfelder geändert.",
    ),
    ("Metadata edit failed", "Metadatenänderung fehlgeschlagen"),
];

const HELP: &str = "\
Schritte
  1. Ziel wählen: links Laufwerk oder Abbild, rechts ext-Bereich.
  2. Scannen (F2): Schnellscan liest nur das Journal, Vollscan auch
     den freien Speicher.
  3. Dateien ansehen (F3) und mit Leertaste markieren.
  4. Retten (F5) in einen neuen Ordner auf einem anderen Laufwerk.

Das Laufwerk wird direkt und schreibgeschützt ohne Einhängen gelesen.
Quelllaufwerk bis zum Ende der Rettung weder nutzen noch einbinden.

Tasten
  F1 ? Hilfe         F2 s Scan          F3 v Vorschau
  F4 f Filter        F5 x Retten        F6 t Zeitachse
  F7 / Name suchen   F8 u Mark. löschen F9 m Menü
  F10 q Beenden      c Ziel wählen      l Baum/Liste
  o Sortieren        w Warnungen        L Sprache
  i Forensik-Spalten g Abbild / Klon    k Prüfen / R Reparieren
  U entsperren       D Abbild-Diff      A OS-Artefakte
  h Laufwerkszustand (auf einem Laufwerk in der Liste)
  Tab Feld wechseln  Enter Öffnen       Backspace Elternordner
  Leertaste, Insert markieren   + - Muster   * umkehren
  n N nächster/vorheriger Treffer   r Ordner & Laufwerke neu lesen
  p Partitionseditor (Zielansicht, schreibt nur auf die Platte)

Ohne F-Tasten: Esc und dann eine Ziffer. Esc 5 = F5, Esc 0 = F10

Zustände
  gepr.  Löschsatz, Blöcke und Dateiformat bestehen alle Prüfungen
  teil   einige Bereiche wiederverwendet oder nicht gefunden
  ungep  zu wenig Nachweis für den ursprünglichen Inhalt
  nullen jedes Byte ist null, evtl. durch SSD getrimmt

Geprüft bedeutet nicht Abgleich mit einem Hash vor dem Löschen.
Vergleichen Sie mit einem vorhandenen Hash.

In der Vorschau
  Tab Text/Hex   d nächster Schaden   Home End Anfang/Ende
  ! markiert Schäden, 0 mit Nullen gefüllte Bereiche.";

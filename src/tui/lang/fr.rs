//! French. The left side is the English text as it stands in the code. A missing row shows English.

pub(super) const TABLE: &[(&str, &str)] = &[
    (crate::tui::help::TEXT, HELP),
    ("PAUSED", "PAUSE"),
    ("STALLED", "BLOQUÉ"),
    ("ETA", "RESTE"),
    (
        "Live scan started. Browse and recover while scanning (z pause, Z stop).",
        "Analyse lancée. Navigation et récup. actives (z pause, Z arrêt).",
    ),
    (
        "Scan paused (z to resume).",
        "Analyse en pause (z pour reprendre).",
    ),
    ("Scan resumed.", "Analyse reprise."),
    (
        "Scan paused briefly for recovery...",
        "Analyse brièvement suspendue pour la récupération...",
    ),
    (
        "Scan stopped. Found files kept for browsing and recovery.",
        "Analyse arrêtée. Les fichiers trouvés restent disponibles pour navigation et récupération.",
    ),
    (
        "Scanning... found files will appear here as they are discovered.",
        "Analyse en cours... les fichiers trouvés apparaîtront ici au fur et à mesure.",
    ),
    ("Stopping scan...", "Arrêt de l'analyse..."),
    ("layout notes", "notes de structure"),
    (
        "Only the first part of the disk was searched. The last row searches all of it.",
        "Seul le début du disque a été analysé. La dernière ligne analyse tout le disque.",
    ),
    ("Names", "Noms"),
    ("external", "externe"),
    (
        "change names Windows or exFAT cannot hold",
        "adapter les noms incompatibles avec Windows ou exFAT",
    ),
    (
        "Names changed to fit the destination, listed in the manifest:",
        "Noms adaptés à la destination, listés dans le manifest :",
    ),
    (
        "Continued from the interrupted scan.",
        "Reprise à partir de l'analyse interrompue.",
    ),
    (
        "The free-space search stopped at a limit, so more deleted files may exist. Run necrofs scan with a higher limit and another catalog:",
        "La recherche dans l'espace libre a atteint sa limite ; d'autres fichiers supprimés peuvent exister. Lancez necrofs scan avec une limite plus haute et un autre catalogue :",
    ),
    (
        "An earlier full scan was interrupted. A full scan goes on from there.",
        "Une analyse complète précédente a été interrompue. Une nouvelle analyse complète reprendra à partir de là.",
    ),
    (
        "The scan was stopped. Progress is kept. Start a full scan to go on.",
        "L'analyse a été arrêtée. La progression est conservée. Lancez une analyse complète pour continuer.",
    ),
    (" (unwritten)", " (non écrit)"),
    (" Esc close ", " Esc fermer "),
    (" No.", " N°"),
    (" Reading... Esc stops ", " Lecture… Esc arrête "),
    (" Up/Down scroll, Esc close ", " ↑↓ défiler, Esc fermer "),
    (" [ Back to disks ]", " [ Retour aux disques ]"),
    (
        " [ Open an image file... ]",
        " [ Ouvrir un fichier image… ]",
    ),
    (
        " [ Search for unlisted ext ranges... ]",
        " [ Chercher autres zones ext… ]",
    ),
    (" [ Type a path... ]", " [ Saisir un chemin… ]"),
    (" files", " fich"),
    ("! damaged", "! endommagé"),
    ("(empty file)", "(fichier vide)"),
    ("0 no data", "0 sans données"),
    ("A different disk", "Disque différent"),
    (
        "A new file for full scan results. Keep it off the source disk.",
        "Un nouveau fichier pour les résultats complets. Enregistrez-le hors du disque source.",
    ),
    (
        "A quick scan is an estimate and cannot start a recovery. A full scan records the source hash and checks each file first.",
        "Une analyse rapide est une estimation et ne permet pas de récupérer. L'analyse complète enregistre le hachage source et vérifie d'abord chaque fichier.",
    ),
    (
        "An estimate from the journal only. A file missing here may still be recoverable. A full scan also searches free space.",
        "Estimation tirée du journal seul. Un fichier absent ici peut rester récupérable. L'analyse complète fouille aussi l'espace libre.",
    ),
    ("Apply", "Appliquer"),
    ("Cancel", "Annuler"),
    ("Catalog", "Catalogue"),
    ("Change line style", "Changer le style de traits"),
    (
        "Check files from the journal",
        "Vérifier les fichiers du journal",
    ),
    (
        "Check the disk connection and free space.",
        "Vérifiez la connexion du disque et l'espace libre.",
    ),
    ("Check transactions", "Vérifier les transactions"),
    (
        "Check whether the device was removed, then refresh the list.",
        "Vérifiez si le périphérique a été retiré, puis actualisez la liste.",
    ),
    (
        "Checking the destination...",
        "Vérification de la destination…",
    ),
    ("Checking the range", "Vérification de la zone"),
    (
        "Checking the reconnected disk",
        "Vérification du disque reconnecté",
    ),
    (
        "Choose a file to view.",
        "Choisissez un fichier à afficher.",
    ),
    (
        "Choose a new or empty folder on a different disk from the source.",
        "Choisissez un dossier neuf ou vide sur un autre disque que la source.",
    ),
    (
        "Choose a range marked ext3 or ext4 on the right.",
        "Choisissez à droite une zone marquée ext3 ou ext4.",
    ),
    ("Choose a target first.", "Choisissez d'abord une cible."),
    (
        "Choose an image file or folder. Disks are in the disk list on the first row.",
        "Choisissez une image ou un dossier. Les disques sont dans la liste de la première ligne.",
    ),
    ("Choose target", "Choisir la cible"),
    ("Clear all marks", "Tout démarquer"),
    ("Close", "Fermer"),
    ("Commit time", "Heure de validation"),
    ("Confirm target and scan", "Confirmer la cible et analyser"),
    ("Connected disks", "Disques connectés"),
    ("Continue", "Continuer"),
    ("Files:", "Fichiers :"),
    ("LIVE", "ACT"),
    ("DEL", "SUPP"),
    ("PREV", "PRÉC"),
    ("live", "actif"),
    ("del", "supp"),
    ("prev", "préc"),
    ("ok", "ok"),
    ("live filesystem", "système de fichiers actif"),
    (
        "live: intact file currently present on the disk",
        "ok : fichier intact actuellement présent sur le disque",
    ),
    ("live file (not deleted)", "fichier actif (non supprimé)"),
    ("deleted file (recovery)", "fichier supprimé (récup.)"),
    (
        "earlier version of existing file",
        "version antérieure d'un fichier existant",
    ),
    (
        "This file currently exists on the filesystem (not deleted).",
        "Ce fichier existe actuellement sur le système de fichiers (non supprimé).",
    ),
    ("Targeted scan", "Analyse ciblée"),
    ("Targeted scan finished", "Analyse ciblée terminée"),
    (
        "Find specific file (fast)",
        "Chercher un fichier précis (rapide)",
    ),
    (
        "Enter a path, filename, or glob (like *.docx). Skips full-source hashing and free-space carving.",
        "Saisissez un chemin, un nom ou un motif (*.docx). Ignore le hachage complet et l'espace libre.",
    ),
    (
        "Type a path, filename, or glob pattern (comma-separated for multiple). Example: /work/report.pdf or *.docx",
        "Saisissez un chemin, un nom ou un motif (séparés par des virgules). Ex. : /work/report.pdf ou *.docx",
    ),
    ("Pattern", "Motif"),
    (
        "Intact live and verified files go under files/. Everything else goes under files_partial/.",
        "Les fichiers actifs intacts et vérifiés vont dans files/. Tout le reste va dans files_partial/.",
    ),
    ("Deleted before", "Supprimé avant"),
    ("Deleted from", "Supprimé depuis"),
    ("Deletion time", "Date de suppression"),
    ("Deletion time unknown", "Suppression inconnue"),
    ("Destination", "Destination"),
    ("Disconnected", "Déconnecté"),
    ("Disk", "Disque"),
    ("Disk removed", "Disque retiré"),
    ("Do not wait", "Ne pas attendre"),
    ("Down", "Bas"),
    ("Elapsed", "Écoulé"),
    ("Engine message", "Message du moteur"),
    (
        "Enlarge the window to 40x12 or more.",
        "Agrandissez la fenêtre à 40x12 ou plus.",
    ),
    ("Enter chooses this range.", "Enter choisit cette zone."),
    (
        "Enter opens it read-only and lists its ranges.",
        "Enter l'ouvre en lecture seule et liste ses zones.",
    ),
    (
        "Enter opens, Backspace goes up",
        "Enter ouvre, Backspace remonte",
    ),
    ("Esc stops", "Esc arrête"),
    (
        "Esc: press 1-9 or 0 for F1-F10",
        "Esc : tapez 1-9 ou 0 pour F1-F10",
    ),
    (
        "F5 creates a new folder here",
        "F5 crée un nouveau dossier ici",
    ),
    ("File", "Fichier"),
    ("Files", "Fichiers"),
    ("Exit", "Fin"),
    ("Files found", "Fichiers trouvés"),
    (
        "Files that were not verified are under files_partial/. They may differ from the originals. Check their damaged ranges in the manifest.",
        "Les fichiers non vérifiés sont dans files_partial/. Ils peuvent différer des originaux. Vérifiez leurs zones endommagées dans le manifest.",
    ),
    ("Filter", "Filtre"),
    ("Find", "Trouv."),
    ("Find by name", "Chercher par nom"),
    ("First", "Début"),
    ("Folder", "Dossier"),
    ("Found", "Trouvé"),
    ("Found by", "Trouvé par"),
    ("Found through", "Trouvé via"),
    ("Free", "Libre"),
    ("Full scan", "Analyse complète"),
    ("Full scan finished", "Analyse complète terminée"),
    ("Full scan needed", "Analyse complète requise"),
    ("Git/Vim trace", "trace Git/Vim"),
    ("FAT/exFAT directory entry", "entrée de dossier FAT/exFAT"),
    ("APFS snapshot", "instantané APFS"),
    ("APFS checkpoint", "point de contrôle APFS"),
    ("snapshot", "instantané"),
    ("checkpoint", "point de contrôle"),
    ("Read HFS+ catalog", "Lire le catalogue HFS+"),
    ("Read HFS+ journal", "Lire le journal HFS+"),
    (
        "Check HFS+ journal candidates",
        "Vérifier les candidats du journal HFS+",
    ),
    ("Read APFS volumes", "Lire les volumes APFS"),
    (
        "Scan APFS checkpoints",
        "Analyser les points de contrôle APFS",
    ),
    (
        "Scan leftover APFS nodes",
        "Analyser les nœuds APFS restants",
    ),
    ("Check APFS candidates", "Vérifier les candidats APFS"),
    ("Read Btrfs subvolumes", "Lire les sous-volumes Btrfs"),
    (
        "Scan orphan Btrfs leaves",
        "Analyser les feuilles Btrfs orphelines",
    ),
    ("Check Btrfs candidates", "Vérifier les candidats Btrfs"),
    (
        "Recovered from a Btrfs snapshot (highest confidence).",
        "Récupéré depuis un instantané Btrfs (confiance maximale).",
    ),
    (
        "Recovered from an unreferenced older-generation Btrfs leaf node (medium confidence).",
        "Récupéré depuis une feuille Btrfs non référencée plus ancienne (confiance moyenne).",
    ),
    (
        "transparently compressed (Btrfs)",
        "compressé de manière transparente (Btrfs)",
    ),
    (
        "Recovered from an immutable APFS snapshot (highest confidence).",
        "Récupéré depuis un instantané APFS immuable (confiance maximale).",
    ),
    (
        "Recovered from an HFS+ journal catalog record (high confidence).",
        "Récupéré depuis une entrée de catalogue du journal HFS+ (confiance élevée).",
    ),
    (
        "Recovered from an earlier APFS container checkpoint (high confidence).",
        "Récupéré depuis un point de contrôle APFS antérieur (confiance élevée).",
    ),
    (
        "Recovered from a leftover unallocated APFS B-tree node (medium confidence).",
        "Récupéré depuis un nœud B-tree APFS non alloué restant (confiance moyenne).",
    ),
    (
        "transparently compressed (decmpfs)",
        "compressé de manière transparente (decmpfs)",
    ),
    ("resource fork", "branche de ressources"),
    ("HFS+ hard link", "lien physique HFS+"),
    (
        "blocks shared with a live file or clone",
        "blocs partagés avec un fichier actif ou un clone",
    ),
    (
        "journal ring wrapped or partially overwritten",
        "journal circulaire bouclé ou partiellement écrasé",
    ),
    (
        "journal checksum failed",
        "échec de la somme de contrôle du journal",
    ),
    ("decompression failed", "échec de la décompression"),
    ("NTFS MFT record", "enregistrement MFT NTFS"),
    ("Read MFT records", "Lire les enregistrements MFT"),
    (
        "Check deleted MFT records",
        "Vérifier les enregistrements MFT supprimés",
    ),
    ("Check F2FS candidates", "Vérifier les candidats F2FS"),
    (
        "Payload bytes are stored directly inside the MFT record.",
        "Le contenu est stocké directement dans l'enregistrement MFT.",
    ),
    (
        "The runlist is intact and corroborated by $UsnJrnl or $LogFile.",
        "La liste de plages est intacte et confirmée par $UsnJrnl ou $LogFile.",
    ),
    (
        "Only the MFT runlist survived without $UsnJrnl or $LogFile corroboration.",
        "Seule la liste de plages MFT subsiste, sans confirmation de $UsnJrnl ni $LogFile.",
    ),
    (
        "NTFS candidates are reported honestly with their evidence and are never marked Ext-verified.",
        "Les candidats NTFS sont signalés avec leurs preuves réelles et ne sont jamais marqués comme vérifiés Ext.",
    ),
    (
        "stored inline inside the MFT record",
        "stocké directement dans l'enregistrement MFT",
    ),
    ("corroborated by $UsnJrnl:$J", "confirmé par $UsnJrnl:$J"),
    ("referenced by $LogFile", "référencé par $LogFile"),
    (
        "MFT LSN predates the oldest $LogFile entry",
        "le LSN MFT précède la plus ancienne entrée de $LogFile",
    ),
    (
        "no $UsnJrnl or $LogFile corroboration",
        "aucune confirmation de $UsnJrnl ni $LogFile",
    ),
    ("LZNT1 compressed stream", "flux compressé LZNT1"),
    (
        "sparse stream with zero-filled holes",
        "flux creux avec des zones remplies de zéros",
    ),
    (
        "named Alternate Data Stream",
        "flux de données alternatif nommé (ADS)",
    ),
    (
        "EFS encrypted; key required",
        "chiffré par EFS ; clé requise",
    ),
    (
        "parent folder MFT record was reused",
        "l'enregistrement MFT du dossier parent a été réutilisé",
    ),
    (
        "some $ATTRIBUTE_LIST extents were missing",
        "des étendues $ATTRIBUTE_LIST manquent",
    ),
    (
        "no surviving $FILE_NAME attribute",
        "aucun attribut $FILE_NAME conservé",
    ),
    ("Read folders", "Lire les dossiers"),
    ("Check deleted files", "Vérifier les fichiers supprimés"),
    ("Hash the whole source", "Hacher toute la source"),
    ("Help", "Aide"),
    ("Image:", "Image :"),
    ("Invert marks", "Inverser la sélection"),
    ("Is this the same disk?", "Est-ce le même disque ?"),
    (
        "It may belong to another source. Enter a new file name. The existing file was not changed.",
        "Il peut appartenir à une autre source. Saisissez un nouveau nom. Le fichier existant n'a pas été modifié.",
    ),
    (
        "Its size and first contents match the lost disk, but no serial number confirms it. It could be a copy.",
        "Sa taille et ses premiers octets correspondent au disque perdu, mais aucun numéro de série ne le confirme. Ce pourrait être une copie.",
    ),
    (
        "Its size or contents differ from the lost disk, so the work does not continue. Plug in the original disk.",
        "Sa taille ou son contenu diffère du disque perdu ; le travail s'arrête. Rebranchez le disque d'origine.",
    ),
    (
        "Keep the source unchanged and report the message below.",
        "Laissez la source intacte et signalez le message ci-dessous.",
    ),
    (
        "Keep the source unchanged and review the message below.",
        "Laissez la source intacte et examinez le message ci-dessous.",
    ),
    ("Kind", "Type"),
    ("Last", "Fin"),
    ("Mark", "Marq."),
    ("Mark by pattern", "Marquer par motif"),
    (
        "Mark files with the space bar first.",
        "Marquez d'abord les fichiers avec la barre d'espace.",
    ),
    ("Marks carried over", "Marques reprises"),
    (
        "Marks matching files in the current list. Example: *.py",
        "Marque les fichiers correspondants dans la liste actuelle. Ex. : *.py",
    ),
    ("Menu", "Menu"),
    ("Modified", "Modifié"),
    ("Name", "Nom"),
    ("New disk connected", "Nouveau disque connecté"),
    ("Newly marked files", "Fichiers nouvellement marqués"),
    ("Next damage", "Zone suiv."),
    ("No", "Non"),
    (
        "No deleted files were found.",
        "Aucun fichier supprimé trouvé.",
    ),
    (
        "No disks found. A disk appears here when you plug it in.",
        "Aucun disque trouvé. Un disque apparaît ici dès qu'il est branché.",
    ),
    (
        "No file matches the filter. Change it with F4.",
        "Aucun fichier ne correspond au filtre. Modifiez-le avec F4.",
    ),
    (
        "No partition table and no ext filesystem were found.",
        "Aucune table de partitions ni aucun système de fichiers ext trouvé.",
    ),
    (
        "No record of when it was deleted.",
        "Aucune trace de la date de suppression.",
    ),
    (
        "No results yet. Press F2 to scan.",
        "Aucun résultat pour l'instant. Appuyez sur F2 pour analyser.",
    ),
    (
        "No trace of deleted files in the journal or free space. Try another range or an earlier image if you have one.",
        "Aucune trace de fichiers supprimés dans le journal ni dans l'espace libre. Essayez une autre zone ou une image plus ancienne.",
    ),
    ("No warnings.", "Aucun avertissement."),
    ("Not found", "Introuvable"),
    (
        "Not scanned yet. Press F2 to scan.",
        "Pas encore analysé. Appuyez sur F2 pour lancer l'analyse.",
    ),
    ("Notes", "Notes"),
    (
        "Notes on the disk layout",
        "Notes sur la structure du disque",
    ),
    ("OK", "OK"),
    (
        "Only files matching every condition are shown. Marks are kept. Dates: 2026-01-31 or 2026-01-31 09:30",
        "Seuls les fichiers remplissant toutes les conditions sont affichés. Les marques sont conservées. Dates : 2026-01-31 ou 2026-01-31 09:30",
    ),
    ("Open", "Ouvrir"),
    (
        "Open a disk or image on the left to list its partitions and free space here.",
        "Ouvrez un disque ou une image à gauche pour afficher ici ses partitions et l'espace libre.",
    ),
    (
        "Open a disk that is not listed by its path.",
        "Ouvrir un disque absent de la liste via son chemin.",
    ),
    (
        "Open an image of a whole disk or of one partition.",
        "Ouvrir l'image d'un disque entier ou d'une partition.",
    ),
    ("Owner", "Propriétaire"),
    ("Owner uid", "UID propriétaire"),
    (
        "Part of a name, or a pattern like *.py, in every folder. n next, N previous",
        "Partie d'un nom ou motif comme *.py, dans tous les dossiers. n suiv., N préc.",
    ),
    (
        "Part of it is in use. Enter lists its ranges.",
        "Une partie est utilisée. Enter liste ses zones.",
    ),
    ("Path", "Chemin"),
    ("Preview", "Aperçu"),
    (
        "Progress saved by a full scan is kept. Nothing unread is mixed into the results.",
        "La progression enregistrée est conservée. Aucune partie non lue n'est mêlée aux résultats.",
    ),
    ("Quick scan", "Analyse rapide"),
    ("Quick scan (estimate)", "Analyse rapide (estim.)"),
    ("Quick scan finished", "Analyse rapide terminée"),
    ("Quit", "Quitter"),
    ("Quit necrofs?", "Quitter necrofs ?"),
    (
        "Quit with F10, then run this command:",
        "Quittez avec F10, puis lancez cette commande :",
    ),
    (
        "Quit with F10. In the Start menu, right-click Terminal and choose Run as administrator. Then run this command:",
        "Quittez avec F10. Dans le menu Démarrer, faites un clic droit sur Terminal et choisissez Exécuter en tant qu'administrateur. Puis lancez cette commande :",
    ),
    ("Range not available", "Zone indisponible"),
    ("Ranges on the disk", "Zones sur le disque"),
    ("Read back and verify", "Relire et vérifier"),
    (
        "Read directly and read-only. It is never mounted and nothing is written to it.",
        "Lu directement en lecture seule. Il n'est jamais monté et rien n'y est écrit.",
    ),
    ("Read filesystem layout", "Lire la structure du système"),
    ("Read journal blocks", "Lire les blocs du journal"),
    (
        "Reading a disk directly needs administrator permission.",
        "La lecture directe d'un disque exige les droits administrateur.",
    ),
    (
        "Reading it needs administrator rights. Enter shows how.",
        "La lecture exige les droits administrateur. Enter explique comment.",
    ),
    (
        "Reading or writing failed.",
        "Échec de la lecture ou de l'écriture.",
    ),
    (
        "Reading the disk layout",
        "Lecture de la structure du disque",
    ),
    (
        "Reading the disk list...",
        "Lecture de la liste des disques…",
    ),
    ("Reading, read-only...", "Lecture seule en cours…"),
    (
        "Reads the journal, orphan maps, free space and the full source hash. Needed for recovery. Large ranges take long.",
        "Lit le journal, les cartes orphelines, l'espace libre et le hachage complet. Requis pour récupérer. Long sur les grandes zones.",
    ),
    (
        "Reads the journal, the filesystem's own change log. Skips free space and the full source hash. An estimate.",
        "Lit seulement le journal des modifications du système de fichiers. Ignore l'espace libre et le hachage complet. Estimation.",
    ),
    (
        "Reads the whole disk for filesystems its table does not list. Large disks take long.",
        "Lit tout le disque pour trouver les systèmes de fichiers absents de la table. Long sur les grands disques.",
    ),
    ("Ready", "Prêt"),
    ("Recover", "Récupérer"),
    ("Recover to:", "Vers :"),
    ("Recovering", "Récupération"),
    (
        "Recovery failed. No result folder was created",
        "La récupération a échoué. Aucun dossier résultat créé",
    ),
    (
        "Recovery finished: all verified",
        "Récupération terminée : tout vérifié",
    ),
    (
        "Recovery finished: nothing verified",
        "Récupération terminée : rien de vérifié",
    ),
    (
        "Recovery finished: only some verified",
        "Récupération terminée : vérification partielle",
    ),
    (
        "Recovery was stopped. The unfinished folder was removed and nothing was produced.",
        "La récupération a été arrêtée. Le dossier inachevé a été supprimé et rien n'a été produit.",
    ),
    ("Refresh", "Actualiser"),
    (
        "Refused: same storage as the source",
        "Refusé : même support que la source",
    ),
    (
        "Report the message below.",
        "Signalez le message ci-dessous.",
    ),
    ("Rescue", "Sauver"),
    ("Reverse", "Inverser"),
    ("Run full scan", "Analyse complète"),
    ("Same disk: continue", "Même disque : continuer"),
    ("Scan", "Scan"),
    ("Scan warnings", "Avertissements d'analyse"),
    ("Search for orphan maps", "Chercher les cartes orphelines"),
    ("Search free space", "Fouiller l'espace libre"),
    ("Search the disk for ext", "Chercher ext sur le disque"),
    ("Searching the disk", "Analyse du disque"),
    ("Show all", "Tout afficher"),
    ("Show results", "Voir résultats"),
    ("Size", "Tail."),
    ("Sort", "Trier"),
    ("Speed", "Vitesse"),
    ("Start", "Démarrer"),
    ("Start full scan", "Lancer l'analyse complète"),
    ("Start recovery", "Lancer la récupération"),
    ("Starting...", "Démarrage…"),
    ("State", "État"),
    ("Stay", "Rester"),
    ("Stop", "Arrêter"),
    (
        "Stop the current job and quit? An unfinished recovery folder is removed.",
        "Arrêter la tâche en cours et quitter ? Un dossier de récupération inachevé sera supprimé.",
    ),
    (
        "Stop the current job? The source is not affected.",
        "Arrêter la tâche en cours ? La source ne sera pas modifiée.",
    ),
    ("Stopping and cleaning up...", "Arrêt et nettoyage…"),
    (
        "Tab other panel · Enter choose · F1 help · F10 quit",
        "Tab autre panneau · Enter choisir · F1 aide · F10 quitter",
    ),
    ("Target", "Cible"),
    ("Text/hex", "Texte/hexa"),
    (
        "That destination was refused. It overlaps the source, is already in use, or lacks space.",
        "Destination refusée : elle chevauche la source, est déjà utilisée ou manque d'espace.",
    ),
    ("That path was not found.", "Ce chemin est introuvable."),
    (
        "The disk is connected again.",
        "Le disque est de nouveau connecté.",
    ),
    (
        "The disk is read directly, so nothing needs to be mounted. Leave the disk unmounted.",
        "Le disque est lu directement sans montage. Laissez-le démonté.",
    ),
    (
        "The disk was disconnected. Plug it in again to continue.",
        "Le disque a été déconnecté. Rebranchez-le pour continuer.",
    ),
    (
        "The disk was disconnected. Plug it in again. It is checked before it is used.",
        "Le disque a été déconnecté. Rebranchez-le ; il sera vérifié avant d'être réutilisé.",
    ),
    (
        "The job stopped on a program error. Do not use its result.",
        "La tâche s'est arrêtée sur une erreur du programme. N'utilisez pas le résultat.",
    ),
    (
        "The new disk could not be checked",
        "Impossible de vérifier le nouveau disque",
    ),
    (
        "The owner must be a number.",
        "Le propriétaire doit être un nombre.",
    ),
    (
        "The scan catalog cannot be used.",
        "Le catalogue d'analyse est inutilisable.",
    ),
    ("The scan failed", "L'analyse a échoué"),
    (
        "The scan reached a resource limit.",
        "L'analyse a atteint une limite de ressources.",
    ),
    (
        "The scan was stopped. The source is unchanged.",
        "L'analyse a été arrêtée. La source est intacte.",
    ),
    (
        "The source or the result failed a check.",
        "La source ou le résultat a échoué à la vérification.",
    ),
    (
        "There is no Ext3/Ext4 filesystem here.",
        "Aucun système de fichiers Ext3/Ext4 ici.",
    ),
    (
        "This disk is in use, so it cannot be chosen.",
        "Ce disque est utilisé et ne peut pas être choisi.",
    ),
    (
        "This file still exists. The entry is its content before it was overwritten.",
        "Ce fichier existe toujours. Cette entrée montre son contenu avant son écrasement.",
    ),
    (
        "This kind cannot be scanned yet.",
        "Ce type ne peut pas encore être analysé.",
    ),
    (
        "This kind of range is not supported. Only ext3 and ext4 can be scanned.",
        "Ce type de zone n'est pas pris en charge. Seuls ext3 et ext4 sont analysables.",
    ),
    (
        "This range cannot be opened",
        "Impossible d'ouvrir cette zone",
    ),
    ("This step about", "Cette étape environ"),
    ("Time", "Date"),
    ("Timeline", "Chronologie"),
    ("Timeline / files", "Chronologie / fichiers"),
    ("Trace: where it came from", "Trace : origine du fichier"),
    ("Transaction", "Transaction"),
    ("Tree / flat list", "Arborescence / liste plate"),
    ("Type a path", "Saisir un chemin"),
    (
        "Type the path of a disk or image that is not listed. It is opened read-only.",
        "Saisissez le chemin d'un disque ou d'une image absent de la liste. Ouverture en lecture seule.",
    ),
    (
        "Unassigned space. Choose a range marked ext.",
        "Espace non attribué. Choisissez une zone marquée ext.",
    ),
    ("Unmark", "Vider"),
    ("Unmark by pattern", "Démarquer par motif"),
    ("Unmarked files", "Fichiers démarqués"),
    (
        "Unmarks matching files in the current list. Example: *.tmp",
        "Démarque les fichiers correspondants de la liste actuelle. Ex. : *.tmp",
    ),
    (
        "Unmount it, then choose it again. Scanning never needs a mount.",
        "Démontez-le puis choisissez-le de nouveau. L'analyse n'exige jamais de montage.",
    ),
    ("Unreadable ranges", "Zones illisibles"),
    (
        "Verified means consistent with the disk's records. Compare with any hashes kept from before the deletion. The source was the same before and after.",
        "Vérifié signifie cohérent avec les enregistrements du disque. Comparez avec vos hachages d'avant suppression. La source était identique avant et après.",
    ),
    ("View", "Voir"),
    (
        "WARNING: bytes changed since the scan",
        "ATTENTION : octets modifiés depuis l'analyse",
    ),
    ("Warnings", "Avertiss."),
    ("Write recovered files", "Écrire les fichiers récupérés"),
    (
        "You do not have permission to read this.",
        "Vous n'avez pas la permission de lire ceci.",
    ),
    (
        "Your marks carry over to the full scan.",
        "Vos marques seront reprises lors de l'analyse complète.",
    ),
    ("all files", "tous les fichiers"),
    (
        "another file with this number",
        "un autre fichier porte ce numéro",
    ),
    ("bad checksums", "sommes incorrectes"),
    ("block copies", "copies de blocs"),
    ("bytes", "octets"),
    (
        "c back to results · Enter choose",
        "c retour aux résultats · Enter choisir",
    ),
    ("carved", "libre"),
    ("checksum bad", "somme erronée"),
    ("checksum ok", "somme ok"),
    ("committed", "validée"),
    (
        "confirmed by a directory record before deletion",
        "confirmé par une entrée de dossier avant suppression",
    ),
    ("deleted", "supprimés"),
    ("deletion time unknown", "date de suppression inconnue"),
    ("denied", "refusé"),
    ("disconnected ", "déconnecté "),
    ("encrypt", "chiffré"),
    ("estimated from traces", "estimé depuis des traces"),
    ("estimated size", "taille estimée"),
    ("files", "fichiers"),
    ("filter on, shown", "filtre actif, affichés"),
    ("folder", "doss."),
    ("found", "trouvé"),
    ("found range", "zone trouvée"),
    ("free", "libre"),
    ("unused", "inutilisé"),
    ("free space contents", "contenu de l'espace libre"),
    ("in use", "occupé"),
    ("journal", "journal"),
    ("journal block", "bloc de journal"),
    (
        "largest or latest first",
        "plus gros ou plus récent d'abord",
    ),
    ("marked", "marqués"),
    ("modified", "modifié"),
    ("needs", "requis"),
    ("new", "nouv."),
    ("no", "non"),
    ("no checksum", "sans somme"),
    ("none", "aucun"),
    (
        "none yet. Choose a disk or an image file.",
        "aucune. Choisissez un disque ou une image.",
    ),
    ("not committed", "non validée"),
    ("opened read-only ", "ouvert en lecture seule "),
    ("orphan", "orph."),
    ("orphan map", "carte orpheline"),
    ("part", "part"),
    ("partial", "partiel"),
    (
        "partial: some ranges were reused or not found",
        "partiel : des zones ont été réutilisées ou restent introuvables",
    ),
    ("partition", "partition"),
    ("processed", "traité"),
    ("recorded size", "taille enregistrée"),
    (
        "same bytes as the scan",
        "mêmes octets que lors de l'analyse",
    ),
    ("start", "début"),
    ("stopping the current job", "arrêt de la tâche en cours"),
    (
        "temporary: the original name was not found",
        "temporaire : le nom d'origine n'a pas été trouvé",
    ),
    ("tier", "niveau de preuve"),
    ("tx", "tx"),
    ("unknown", "inconnu"),
    ("unknown model", "modèle inconnu"),
    ("unver", "n.vér"),
    ("unverified", "non vérifié"),
    (
        "unverified: not enough evidence for the original content",
        "non vérifié : preuves insuffisantes du contenu d'origine",
    ),
    ("up", "haut"),
    ("verif", "vérif"),
    ("verified", "vérifié"),
    (
        "verified: deletion record, blocks and format all pass",
        "vérifié : suppression, blocs et format valides",
    ),
    ("warnings", "alertes"),
    ("whole", "entier"),
    (
        "write a date like 2026-01-31.",
        "saisissez une date telle que 2026-01-31.",
    ),
    ("zeros", "zéros"),
    ("zeros only", "zéros uniquement"),
    (
        "zeros: every byte reads as zero, possibly trimmed",
        "zéros : tous les octets valent zéro, possible TRIM",
    ),
    ("■ Damaged ranges", "■ Zones endommagées"),
    ("■ Deletion", "■ Suppression"),
    ("■ File", "■ Fichier"),
    (
        "■ Location: file block → disk block",
        "■ Emplacement : bloc fichier → bloc disque",
    ),
    (
        "■ Location: file cluster → disk cluster",
        "■ Emplacement : cluster fichier → cluster disque",
    ),
    (
        "■ How the file was found",
        "■ Comment le fichier a été trouvé",
    ),
    (
        "The deleted entry records where all of its clusters were. Nothing records whether they still hold its bytes.",
        "L'entrée supprimée indique tous ses clusters. Rien n'indique s'ils contiennent encore ses octets.",
    ),
    (
        "Only the first cluster is recorded. The others are assumed to follow it. This is a guess.",
        "Seul le premier cluster est enregistré. Les suivants sont supposés contigus : c'est une hypothèse.",
    ),
    (
        "FAT and exFAT keep no journal and no deletion time, so no file is verified.",
        "FAT et exFAT n'ont ni journal ni date de suppression ; aucun fichier n'est vérifié.",
    ),
    (
        "clusters assumed to be consecutive",
        "clusters supposés consécutifs",
    ),
    (
        "cluster chain left in the FAT, not confirmed",
        "chaîne de clusters restée dans la FAT, non confirmée",
    ),
    (
        "stored in one piece, as the entry records",
        "stocké d'un seul tenant, selon l'entrée",
    ),
    (
        "listed in a deleted folder",
        "listé dans un dossier supprimé",
    ),
    (
        "some clusters now belong to a live file",
        "certains clusters appartiennent maintenant à un fichier actif",
    ),
    (
        "some clusters are marked in use",
        "certains clusters sont marqués comme utilisés",
    ),
    (
        "the FAT copies differ along its chain",
        "les copies FAT diffèrent le long de la chaîne",
    ),
    (
        "time stored without a time zone, shown as UTC",
        "heure stockée sans fuseau horaire, affichée en UTC",
    ),
    (
        "the end was never written and reads as zeros",
        "la fin n'a jamais été écrite et se lit en zéros",
    ),
    (
        "the clusters run past the end of the volume",
        "les clusters dépassent la fin du volume",
    ),
    ("Now used by:", "Utilisé maintenant par :"),
    ("■ Name evidence", "■ Preuve du nom"),
    ("■ Older copies of", "■ Anciennes copies de"),
    (
        "■ Other results for this number or path",
        "■ Autres résultats pour ce numéro ou chemin",
    ),
    ("■ Ranges filled with zeros", "■ Zones remplies de zéros"),
    ("■ Related warnings", "■ Avertissements liés"),
    (
        "Open a disk or image first.",
        "Ouvrez d'abord un disque ou une image.",
    ),
    (
        "Cannot open partition editor",
        "Impossible d'ouvrir l'éditeur de partitions",
    ),
    ("Partition editor", "Éditeur de partitions"),
    ("pending", "en attente"),
    ("No.", "N°"),
    ("Diff", "Modif"),
    ("Start LBA", "LBA début"),
    ("Type", "Type"),
    ("free space", "espace libre"),
    ("primary", "primaire"),
    ("backup", "sauveg."),
    ("No partition table", "Aucune table de partitions"),
    (
        "Staged changes stay in memory until w. Writes go to disk only (kernel not notified).",
        "Les modifications restent en mémoire jusqu'à w. Écriture sur disque seul (noyau non notifié).",
    ),
    (
        "u undo · U discard · w write · Esc close",
        "u annuler · U rejeter · w écrire · Esc fermer",
    ),
    ("Init", "Init"),
    ("Add", "Ajout"),
    ("Del", "Suppr"),
    ("Edit", "Édit"),
    ("Grow", "Agrand"),
    ("Undo", "Annul"),
    ("Write", "Écrire"),
    ("+ ADD", "+ AJOUT"),
    ("- DEL", "- SUPPR"),
    ("~ EDIT", "~ ÉDIT"),
    ("^ GROW", "^ AGRAND"),
    ("! INIT GPT", "! INIT GPT"),
    ("! INIT MBR", "! INIT MBR"),
    ("↺ REPAIR", "↺ RÉPARER"),
    ("+ RECOVER", "+ RESTAUR"),
    ("Linux filesystem", "Système de fichiers Linux"),
    ("EFI System Partition", "Partition système EFI"),
    (
        "Windows (NTFS / FAT / exFAT)",
        "Windows (NTFS / FAT / exFAT)",
    ),
    ("Apple APFS", "Apple APFS"),
    ("Apple HFS+", "Apple HFS+"),
    ("Linux swap", "Échange Linux (swap)"),
    (
        "Undid last staged change.",
        "Dernière modification en attente annulée.",
    ),
    ("Nothing to undo.", "Rien à annuler."),
    (
        "Discarded all staged changes.",
        "Toutes les modifications en attente ont été rejetées.",
    ),
    (
        "Discard staged partition changes?",
        "Rejeter les modifications de partitions en attente ?",
    ),
    (
        "Nothing has been written to disk yet.",
        "Rien n'a encore été écrit sur le disque.",
    ),
    ("Discard", "Rejeter"),
    ("Unsaved changes", "Modifications non enregistrées"),
    ("Initialize disk", "Initialiser le disque"),
    (
        "All existing partition entries will be cleared (staged until write).",
        "Toutes les partitions existantes seront effacées (en attente jusqu'à l'écriture).",
    ),
    (
        "Recommended UEFI table with primary and backup copies.",
        "Table UEFI recommandée avec copie principale et copie de sauvegarde.",
    ),
    (
        "Legacy PC table (4 primary slots, clears stale GPT headers).",
        "Ancienne table PC (4 entrées primaires, efface les anciens en-têtes GPT).",
    ),
    ("Stage init", "Préparer l'init."),
    (
        "No partition table yet. Press i to initialize GPT or MBR.",
        "Pas encore de table de partitions. Appuyez sur i pour initialiser GPT ou MBR.",
    ),
    ("No free space available.", "Aucun espace libre disponible."),
    ("Start (bytes or lba:N)", "Début (octets ou lba:N)"),
    ("Size (bytes or max)", "Taille (octets ou max)"),
    ("GPT name", "Nom GPT"),
    ("Flags", "Attr."),
    ("Bootable / active", "Amorçable / active"),
    ("Stage add", "Préparer l'ajout"),
    ("Add partition", "Ajouter une partition"),
    (
        "Select an active partition row to delete.",
        "Sélectionnez une partition active à supprimer.",
    ),
    (
        "Staged delete for partition",
        "Suppression préparée pour la partition",
    ),
    (
        "Cannot delete partition",
        "Impossible de supprimer la partition",
    ),
    (
        "Select an active partition row to edit.",
        "Sélectionnez une partition active à modifier.",
    ),
    ("Stage edit", "Préparer la modif."),
    ("Edit partition", "Modifier la partition"),
    (
        "Select an active partition row to grow.",
        "Sélectionnez une partition active à agrandir.",
    ),
    (
        "Cannot grow partition",
        "Impossible d'agrandir la partition",
    ),
    (
        "No contiguous trailing free space after this partition.",
        "Aucun espace libre contigu après cette partition.",
    ),
    ("Current size", "Taille actuelle"),
    (
        "Filesystem resize (e.g. resize2fs, ntfsresize) is a separate OS step.",
        "Le redimensionnement du système de fichiers (ex. resize2fs, ntfsresize) est une étape OS séparée.",
    ),
    ("New size (bytes or max)", "Nouvelle taille (octets ou max)"),
    ("Stage grow", "Préparer l'agrand."),
    ("Grow partition", "Agrandir la partition"),
    (
        "Repair damaged GPT header/table",
        "Réparer l'en-tête ou la table GPT endommagé",
    ),
    (
        "Rebuilds the damaged copy from the valid GPT copy.",
        "Reconstruit la copie endommagée à partir de la copie GPT valide.",
    ),
    (
        "Recover filesystems from free space",
        "Retrouver les systèmes de fichiers dans l'espace libre",
    ),
    (
        "No recoverable filesystems found in unallocated space.",
        "Aucun système de fichiers récupérable dans l'espace non alloué.",
    ),
    ("Stage recovery", "Préparer la rest."),
    ("Repair / Recover table", "Réparer / Restaurer la table"),
    (
        "No staged changes to write.",
        "Aucune modification en attente à écrire.",
    ),
    ("Write refused", "Écriture refusée"),
    (
        "Confirm partition table write (disk only; kernel not notified)",
        "Confirmer l'écriture de la table (disque seul ; noyau non notifié)",
    ),
    ("Auto backup", "Sauvegarde auto"),
    (
        "Type exact target name to confirm",
        "Saisissez le nom exact de la cible pour confirmer",
    ),
    ("Confirm", "Confirmer"),
    ("Write to disk", "Écrire sur le disque"),
    ("Apply & Write", "Appliquer et écrire"),
    (
        "Staged fresh GPT initialization.",
        "Initialisation GPT vierge préparée.",
    ),
    (
        "Staged fresh MBR initialization.",
        "Initialisation MBR vierge préparée.",
    ),
    (
        "Cannot initialize disk",
        "Impossible d'initialiser le disque",
    ),
    ("Staged new partition", "Nouvelle partition préparée"),
    ("Cannot add partition", "Impossible d'ajouter la partition"),
    ("Invalid input", "Saisie invalide"),
    (
        "Staged edit for partition",
        "Modification préparée pour la partition",
    ),
    (
        "Cannot edit partition",
        "Impossible de modifier la partition",
    ),
    (
        "Staged grow for partition",
        "Agrandissement préparé pour la partition",
    ),
    ("Staged GPT repair.", "Réparation GPT préparée."),
    ("Cannot repair GPT", "Impossible de réparer GPT"),
    (
        "Staged recovered partitions:",
        "Partitions retrouvées préparées :",
    ),
    ("No partitions recovered", "Aucune partition retrouvée"),
    (
        "Confirmation did not match",
        "La confirmation ne correspond pas",
    ),
    (
        "No bytes were written. Exact text required",
        "Aucun octet écrit. Texte exact requis",
    ),
    (
        "Partition table written successfully.",
        "Table de partitions écrite avec succès.",
    ),
    ("Bytes written", "Octets écrits"),
    ("Backup saved", "Sauvegarde enregistrée"),
    (
        "Partition table written to disk only. The OS kernel was not notified; re-plug the disk or run your OS partition reload tool (e.g. partprobe) if you want the OS to see the new layout.",
        "Table écrite sur le disque uniquement. Le noyau n'a pas été notifié ; rebranchez le disque ou lancez un outil OS (ex. partprobe) pour recharger la disposition.",
    ),
    ("Write complete", "Écriture terminée"),
    ("Write failed", "Échec de l'écriture"),
    ("↔ RESIZE", "↔ REDIM"),
    (
        "Select an active partition row to resize.",
        "Sélectionnez une partition active à redimensionner.",
    ),
    (
        "Cannot resize partition",
        "Impossible de redimensionner la partition",
    ),
    ("Filesystem", "Système de fichiers"),
    (
        "Shrinking relocates tail data first; growing expands the table first.",
        "Réduire déplace d'abord les données de fin ; agrandir étend d'abord la table.",
    ),
    (
        "Target size (MiB/GiB/bytes/min/max)",
        "Taille cible (MiB/GiB/octets/min/max)",
    ),
    ("Stage resize", "Préparer redim."),
    ("Resize partition", "Redimensionner la partition"),
    (
        "Staged resize for partition",
        "Redimensionnement préparé pour la partition",
    ),
    ("Resize", "Redim."),
    (
        "Select a local file on the right side first.",
        "Sélectionnez d'abord un fichier local à droite.",
    ),
    (
        "Cannot copy file to disk",
        "Impossible de copier le fichier sur le disque",
    ),
    (
        "Copy local file to disk",
        "Copier un fichier local sur le disque",
    ),
    ("Source file", "Fichier source"),
    ("Allocated units", "Unités allouées"),
    ("Overwrites existing file!", "Écrase le fichier existant !"),
    (
        "Disk-only write: the OS kernel is not notified.",
        "Écriture disque seul : le noyau OS n'est pas notifié.",
    ),
    (
        "Type the exact filename below to confirm:",
        "Saisissez le nom exact du fichier ci-dessous pour confirmer :",
    ),
    ("Confirm name", "Confirmer le nom"),
    (
        "Typed filename does not match. Nothing was written.",
        "Le nom saisi ne correspond pas. Rien n'a été écrit.",
    ),
    ("Copy to disk failed", "Échec de la copie sur le disque"),
    ("Copied to disk.", "Copié sur le disque."),
    (
        "F5 recover · P copy file to disk",
        "F5 récupérer · P copier vers disque",
    ),
    ("health:OK", "OK"),
    ("health:WARN", "ALRT"),
    ("health:CRIT", "CRIT"),
    (
        "A new check found no problems.",
        "Une nouvelle vérification n'a trouvé aucun problème.",
    ),
    (
        "A new check still finds problems.",
        "Une nouvelle vérification trouve encore des problèmes.",
    ),
    (
        "A new file holds a copy of every byte. Scan the copy instead of a failing disk.",
        "Un nouveau fichier contiendra la copie de chaque octet. Analysez la copie plutôt qu'un disque défaillant.",
    ),
    ("AFF4", "AFF4"),
    ("Accessed", "Accédé"),
    (
        "Auto-expand grows the last partition onto a larger target. Auto-shrink fits it onto a smaller one when the data fits. New UUIDs keeps the two disks apart.",
        "L'auto-extension agrandit la dernière partition sur une cible plus grande. L'auto-réduction l'adapte à une plus petite si les données tiennent. Les nouveaux UUID séparent les deux disques.",
    ),
    ("Bus", "Bus"),
    (
        "Byte for byte. Every tool can read it.",
        "Octet pour octet. Lisible par tous les outils.",
    ),
    ("Changed", "Changé"),
    ("Check integrity", "Vérifier l'intégrité"),
    ("Checking integrity", "Vérification de l'intégrité"),
    ("Choose a disk first.", "Choisissez d'abord un disque."),
    (
        "Choose a range on the right first, then press k.",
        "Choisissez d'abord une zone à droite, puis appuyez sur k.",
    ),
    (
        "Choose where the image goes and its format. Keep it off the source disk.",
        "Choisissez l'emplacement et le format de l'image. Placez-la hors du disque source.",
    ),
    ("Clone finished", "Clonage terminé"),
    ("Clone now", "Cloner"),
    (
        "Clone to another disk or image file",
        "Cloner vers un autre disque ou fichier image",
    ),
    ("Cloning", "Clonage"),
    ("Compressed size", "Taille compressée"),
    (
        "Compressed while copying, so free space takes almost no room.",
        "Compressé pendant la copie : l'espace libre prend très peu de place.",
    ),
    ("Confirm the clone", "Confirmer le clonage"),
    (
        "Copies the whole source onto an existing disk or file. Everything on the target is replaced.",
        "Copie toute la source sur un disque ou fichier existant. Tout le contenu de la cible est remplacé.",
    ),
    ("Copy", "Copier"),
    (
        "Copy the files you need first, then use the repair tool of the operating system.",
        "Copiez d'abord les fichiers nécessaires, puis utilisez l'outil de réparation du système.",
    ),
    ("Copy the source", "Copier la source"),
    ("Created", "Créé"),
    ("Details", "Détails"),
    ("Disk health", "Santé du disque"),
    ("E01 (EWF)", "E01 (EWF)"),
    ("Engine advice", "Conseil du moteur"),
    ("Ent.", "Ent."),
    (
        "Every read can wear a failing disk further. Image it once, then scan the image.",
        "Chaque lecture peut user davantage un disque défaillant. Créez une image une seule fois, puis analysez l'image.",
    ),
    (
        "Everything on this target is replaced:",
        "Tout le contenu de cette cible sera remplacé :",
    ),
    (
        "Failing. Make an image before scanning.",
        "Défaillant. Créez une image avant d'analyser.",
    ),
    ("Forensic columns", "Colonnes forensiques"),
    ("Forensic columns off.", "Colonnes forensiques désactivées."),
    (
        "Forensic columns: entropy, MIME type, flags, and hashes below.",
        "Colonnes forensiques : entropie, type MIME, attributs et hachages ci-dessous.",
    ),
    (
        "Forensic container of compressed chunks. Cannot be split.",
        "Conteneur forensique de blocs compressés. Non fractionnable.",
    ),
    (
        "Forensic format with its own MD5 and SHA-1. Can be split.",
        "Format forensique avec ses propres MD5 et SHA-1. Fractionnable.",
    ),
    ("Format", "Format"),
    (
        "Healthy. The disk reports no warning signs.",
        "Sain. Le disque ne signale aucun signe d'alerte.",
    ),
    ("Image", "Image"),
    ("Image created", "Image créée"),
    ("Imaging failed", "Échec de l'image"),
    (
        "Imaging was stopped. A partial file may remain where the image was going.",
        "La création de l'image a été arrêtée. Un fichier partiel peut rester à destination.",
    ),
    ("Integrity check", "Contrôle d'intégrité"),
    ("Life left", "Durée restante"),
    ("Life used", "Usure"),
    (
        "Make a raw image of it with g, then work on the raw image.",
        "Créez une image brute avec g, puis travaillez sur cette image.",
    ),
    ("Make an image", "Créer une image"),
    (
        "Make an image before scanning",
        "Créer image avant l'analyse",
    ),
    ("Make an image file", "Créer un fichier image"),
    (
        "Make an image with g and work on the image, or use the disk from another computer.",
        "Créez une image avec g pour travailler dessus, ou branchez le disque sur un autre ordinateur.",
    ),
    ("Making an image", "Création d'image"),
    ("Media", "Support"),
    ("Media errors", "Erreurs support"),
    ("Model", "Modèle"),
    (
        "More problems, not shown:",
        "Autres problèmes non affichés :",
    ),
    ("Next", "Suivant"),
    (
        "No health data. The disk or its connection does not report it.",
        "Aucune donnée de santé. Le disque ou son interface ne la transmet pas.",
    ),
    (
        "No integrity problems were found.",
        "Aucun problème d'intégrité détecté.",
    ),
    (
        "No problem here can be repaired safely.",
        "Aucun problème ici ne peut être réparé sans risque.",
    ),
    ("Nothing was repaired", "Rien n'a été réparé"),
    (
        "Nothing was written. R repairs what can be repaired safely, after you type the file name.",
        "Rien n'a été écrit. R répare ce qui peut l'être sans risque, après saisie du nom de fichier.",
    ),
    ("Options", "Options"),
    ("Output", "Sortie"),
    ("Pending sectors", "Secteurs en attente"),
    ("Plan the clone", "Planifier le clonage"),
    ("Planned repairs:", "Réparations prévues :"),
    ("Planned resize", "Redimensionnement prévu"),
    ("Planning the clone", "Planification du clonage"),
    ("Power cycles", "Cycles d'allumage"),
    ("Power-on hours", "Heures de marche"),
    ("Problems found", "Problèmes trouvés"),
    ("Raw (.img)", "Brut (.img)"),
    ("Raw + zstd (.img.zst)", "Brut + zstd (.img.zst)"),
    (
        "Reading the health of the disk...",
        "Lecture de la santé du disque…",
    ),
    ("Reallocated sectors", "Secteurs réalloués"),
    (
        "Reasons reported by the disk:",
        "Motifs signalés par le disque :",
    ),
    ("Repair (R)", "Réparer (R)"),
    ("Repair finished", "Réparation terminée"),
    (
        "Repair finished, problems remain",
        "Réparation terminée, problèmes restants",
    ),
    ("Repair in place", "Réparation sur place"),
    ("Repair is not offered", "Réparation non proposée"),
    ("Repairing", "Réparation"),
    ("Serial", "N° de série"),
    ("Source size", "Taille source"),
    ("Spare", "Réserve"),
    ("Split size", "Taille de segment"),
    (
        "Split size: write a number of bytes such as 4GiB.",
        "Taille de segment : indiquez une taille telle que 4GiB.",
    ),
    (
        "Split: empty for one file, or a size such as 4GiB. Used blocks only skips free space of clean ext, FAT, exFAT, NTFS and HFS+ volumes.",
        "Segment : vide pour un seul fichier, ou taille comme 4GiB. Blocs utilisés seuls ignore l'espace libre des volumes propres ext, FAT, exFAT, NTFS et HFS+.",
    ),
    ("Start imaging", "Lancer l'image"),
    ("Temperature", "Température"),
    (
        "That file already exists. Choose a new name.",
        "Ce fichier existe déjà. Choisissez un autre nom.",
    ),
    (
        "The SHA-256 is of the source bytes. Keep it to show later that the image is unchanged.",
        "Ce SHA-256 couvre les octets source. Conservez-le pour prouver ensuite que l'image n'a pas changé.",
    ),
    ("The check failed", "Le contrôle a échoué"),
    (
        "The clone cannot be planned",
        "Impossible de planifier le clonage",
    ),
    ("The clone failed", "Le clonage a échoué"),
    (
        "The file's own dates: FROM, FROM..BEFORE or ..BEFORE",
        "Dates propres au fichier : DÉBUT, DÉBUT..AVANT ou ..AVANT",
    ),
    (
        "The health of this disk was not read. Image files have none.",
        "La santé de ce disque n'a pas été lue. Les fichiers image n'en ont pas.",
    ),
    ("The repair failed", "La réparation a échoué"),
    ("The source is only read.", "La source est lue uniquement."),
    (
        "The target must differ from the source.",
        "La cible doit différer de la source.",
    ),
    (
        "This disk holds the running system, so nothing is written to it.",
        "Ce disque contient le système actif ; rien n'y sera écrit.",
    ),
    (
        "This is a virtual disk or forensic container, which necrofs only reads.",
        "Il s'agit d'un disque virtuel ou conteneur forensique, ouvert en lecture seule par necrofs.",
    ),
    (
        "This step cannot be stopped safely. Wait for it to finish.",
        "Cette étape ne peut pas être arrêtée sans risque. Attendez la fin.",
    ),
    (
        "This target cannot be repaired",
        "Cette cible ne peut pas être réparée",
    ),
    (
        "Type the disk or image file that receives the copy.",
        "Saisissez le disque ou fichier image qui recevra la copie.",
    ),
    (
        "Type the disk or image file that receives the copy. It must already exist.",
        "Saisissez le disque ou fichier image recevant la copie. Il doit déjà exister.",
    ),
    (
        "Type where the image goes.",
        "Saisissez le chemin de destination de l'image.",
    ),
    ("Uncorrectable sectors", "Secteurs incorrigibles"),
    ("Unsafe shutdowns", "Arrêts brutaux"),
    ("Verified SHA-256", "SHA-256 vérifié"),
    (
        "Warning signs. Copy what matters soon.",
        "Signes d'alerte. Copiez rapidement les données importantes.",
    ),
    (
        "Writing. Do not unplug the disk.",
        "Écriture en cours. Ne débranchez pas le disque.",
    ),
    ("Written (TBW)", "Écrit (TBW)"),
    ("auto-expand", "auto-extension"),
    ("auto-shrink", "auto-réduction"),
    ("can be repaired", "réparable"),
    ("cannot be repaired safely", "non réparable sans risque"),
    ("copied", "copié"),
    ("error", "erreur"),
    ("info", "info"),
    (
        "necrofs only inspects this kind of filesystem. It does not repair it.",
        "necrofs inspecte seulement ce type de système de fichiers, sans le réparer.",
    ),
    ("new UUIDs", "nouveaux UUID"),
    ("repairable", "réparable"),
    ("saved", "économisé"),
    ("skipped free space", "espace libre ignoré"),
    ("threshold", "seuil"),
    ("used blocks only", "blocs utilisés seuls"),
    ("warning", "alerte"),
    // v1.0.0: ZFS, ISO 9660, UDF, SquashFS
    ("Check ZFS candidates", "Vérifier les candidats ZFS"),
    ("Read ISO 9660 files", "Lire les fichiers ISO 9660"),
    ("Read UDF files", "Lire les fichiers UDF"),
    ("Read SquashFS files", "Lire les fichiers SquashFS"),
    // v1.0.0: Partition formatter
    ("! FORMAT", "! FORMAT"),
    (
        "Select an active partition row to format.",
        "Sélectionnez une partition active à formater.",
    ),
    ("Format partition", "Formater la partition"),
    (
        "Formatting erases all data inside this partition (staged until write).",
        "Le formatage efface toutes les données de cette partition (en attente jusqu'à l'écriture).",
    ),
    ("Partition", "Partition"),
    ("Volume label (optional)", "Nom du volume (optionnel)"),
    ("Stage format", "Préparer format."),
    (
        "Staged format for partition",
        "Formatage préparé pour la partition",
    ),
    (
        "Cannot format partition",
        "Impossible de formater la partition",
    ),
    ("part:Format", "Formater"),
    // v1.0.0: Unlock, diff, OS artifacts
    ("Unlock encrypted volume", "Déverrouiller le volume chiffré"),
    ("Diff against image", "Comparer à une image"),
    ("Forensic artifacts", "Artefacts forensiques"),
    (
        "Encrypted volume. Press U to unlock read-only.",
        "Volume chiffré. Appuyez sur U pour déverrouiller en lecture seule.",
    ),
    (
        "Unlocking encrypted volume",
        "Déverrouillage du volume chiffré",
    ),
    ("Comparing images", "Comparaison des images"),
    ("Extracting OS artifacts", "Extraction des artefacts OS"),
    (
        "Choose an encrypted region on the right first, then press U.",
        "Choisissez d'abord une zone chiffrée à droite, puis appuyez sur U.",
    ),
    (
        "Read-only unlock in memory. Your key is masked and never saved or logged.",
        "Déverrouillage en lecture seule en mémoire. Clé masquée, jamais enregistrée.",
    ),
    (
        "Enter the 48-digit BitLocker recovery password.",
        "Saisissez le mot de passe de récupération BitLocker à 48 chiffres.",
    ),
    (
        "Enter the LUKS passphrase.",
        "Saisissez la phrase secrète LUKS.",
    ),
    ("Recovery key", "Clé de récupération"),
    ("Passphrase", "Phrase secrète"),
    ("Unlock", "Déverrouiller"),
    (
        "Type a passphrase or recovery key.",
        "Saisissez une phrase secrète ou une clé de récupération.",
    ),
    (
        "Unlock failed. Check your key and try again.",
        "Échec du déverrouillage. Vérifiez votre clé et réessayez.",
    ),
    (
        "Diff against earlier image",
        "Comparer à une image antérieure",
    ),
    ("After (current)", "Après (actuel)"),
    (
        "Enter the path of the earlier (before) disk or image. Both are opened read-only.",
        "Indiquez le chemin du disque ou de l'image antérieurs (avant). Les deux s'ouvrent en lecture seule.",
    ),
    ("Before image", "Image avant"),
    ("Compare", "Comparer"),
    (
        "Type the path of the before image.",
        "Saisissez le chemin de l'image antérieure.",
    ),
    ("Diff failed", "Échec de la comparaison"),
    ("Diff report", "Rapport de comparaison"),
    ("Before", "Avant"),
    ("After", "Après"),
    ("Ransomware suspect", "Suspect rançongiciel"),
    ("Deleted", "Supprimé"),
    ("Renamed", "Renommé"),
    (
        "No file differences found.",
        "Aucune différence de fichier trouvée.",
    ),
    (
        "Artifact extraction failed",
        "Échec de l'extraction des artefacts",
    ),
    (
        "No forensic OS artifacts were found.",
        "Aucun artefact OS forensique trouvé.",
    ),
    ("SQLite databases", "Bases SQLite"),
    ("Windows shortcuts (.lnk)", "Raccourcis Windows (.lnk)"),
    ("Windows Prefetch (.pf)", "Prefetch Windows (.pf)"),
    ("Windows Event Logs (.evtx)", "Journaux Windows (.evtx)"),
    ("Registry hives", "Ruches du Registre"),
    (
        "Zone.Identifier (mark-of-the-web)",
        "Zone.Identifier (origine web)",
    ),
    ("macOS com.apple.quarantine", "macOS com.apple.quarantine"),
    (
        "Export to disk image / Clone",
        "Exporter image disque / Cloner",
    ),
    (
        "Rescue failing disk to image (multi-pass)",
        "Secourir disque défaillant (multipasse)",
    ),
    (
        "Multi-pass bad-sector copy with an atomic mapfile and resume support.",
        "Copie multipasse des secteurs défectueux avec carte atomique et reprise.",
    ),
    (
        "Choose output image and mapfile paths off the source disk. Resume continues from an existing mapfile.",
        "Placez l'image et la carte hors du disque source. La reprise continue depuis la carte existante.",
    ),
    ("Mapfile", "Fichier carte"),
    ("Priority files", "Fichiers prio."),
    ("resume from mapfile", "reprendre via la carte"),
    ("Start rescue", "Lancer secours"),
    (
        "Type the mapfile path.",
        "Saisissez le chemin du fichier carte.",
    ),
    (
        "Output and mapfile paths must differ.",
        "Les chemins image et carte doivent différer.",
    ),
    (
        "Mapfile already exists. Enable resume or pick a new name.",
        "La carte existe déjà. Activez la reprise ou changez de nom.",
    ),
    (
        "To resume, both output image and mapfile must already exist.",
        "Pour reprendre, l'image et la carte doivent exister.",
    ),
    ("Rescue finished", "Secours terminé"),
    (
        "Rescue stopped. Mapfile saved; enable resume to continue.",
        "Secours arrêté. Carte enregistrée ; activez la reprise pour continuer.",
    ),
    ("Rescue failed", "Échec du secours"),
    ("Rescued", "Secourus"),
    ("Bad sectors", "Secteurs défect."),
    ("Passes", "Passes"),
    ("Phase", "Phase"),
    ("Rescuing disk", "Secours du disque"),
    ("Rescue priority ranges", "Zones prioritaires"),
    ("Rescue fast copy", "Copie rapide"),
    ("Rescue trim bad edges", "Découpe bords défect."),
    ("Rescue reverse scrape", "Grattage inverse"),
    ("Rescue retry bad sectors", "Nouvel essai secteurs"),
    ("Boot diagnostics", "Diag. démarrage"),
    ("Checking boot configuration", "Vérification du démarrage"),
    ("Boot check failed", "Échec diag. démarrage"),
    (
        "No boot problems were found.",
        "Aucun problème de démarrage détecté.",
    ),
    ("Boot problems found", "Problèmes de démarrage"),
    ("Table", "Table"),
    ("UEFI ESP", "UEFI ESP"),
    ("not found", "introuvable"),
    ("UEFI bootloaders", "Chargeurs UEFI"),
    ("Partitions", "Partitions"),
    ("Issues", "Problèmes"),
    ("Remediation", "Réparation"),
    ("Quick find file", "Recherche rapide"),
    (
        "Choose a range on the right first, then press O.",
        "Choisissez d'abord une plage à droite, puis O.",
    ),
    (
        "No matching live or deleted file was found. Press F2 or choose Start full scan for a full streaming scan.",
        "Aucun fichier actif ou supprimé trouvé. Appuyez sur F2 ou lancez une analyse complète.",
    ),
    ("Archive (.tar.zst)", "Archive (.tar.zst)"),
    (
        "Single compressed archive with manifest, log, and SHA256SUMS.",
        "Archive compressée unique avec manifest, journal et SHA256SUMS.",
    ),
    ("Disk image (.img)", "Image disque (.img)"),
    (
        "Fresh GPT disk image formatted in pure Rust with files copied mount-free.",
        "Nouvelle image GPT formatée en Rust pur, fichiers copiés sans montage.",
    ),
    ("Image FS", "FS image"),
    (
        "Recovery finished: archive created",
        "Récupération finie : archive créée",
    ),
    (
        "Recovery finished: disk image created",
        "Récupération finie : image créée",
    ),
    ("Archive", "Archive"),
    (
        "Names changed for compatibility:",
        "Noms adaptés pour compatibilité :",
    ),
];

const HELP: &str = "\
Étapes
  1. Choisir une cible : disque ou image à gauche, zone ext à droite.
  2. Analyser (F2) : rapide (journal seul) ou complète (espace libre).
  3. Examiner les fichiers (F3) et les marquer avec Espace.
  4. Récupérer (F5) dans un nouveau dossier sur un autre disque.

Le disque est lu directement en lecture seule, sans montage.
N'utilisez ni ne montez le disque source avant la fin de la récupération.

Touches
  F1 ? aide          F2 s analyser      F3 v aperçu
  F4 f filtre        F5 x récupérer     F6 t chronologie
  F7 / chercher nom  F8 u tout démarq.  F9 m menu
  F10 q quitter      c choisir cible    l arbre/liste
  o trier            w avertissements   L langue
  i col. forensiques g image ou clone   k contrôle / R réparer
  U déverr. chiffré  D comparer images  A artefacts OS
  O rech. rapide     B diag. démarrage h santé disque
  Tab autre panneau  Enter ouvrir       Backspace dossier parent
  Espace, Insert marquer   + - motif    * inverser
  n N suiv., préc.   r relire dossiers et disques
  p éditeur de partitions (écran cible, écriture disque seul)

Sans touches F : Esc puis un chiffre. Esc 5 = F5, Esc 0 = F10

États
  vérif  suppression, blocs disque et format tous valides
  part   des zones ont été réutilisées ou restent introuvables
  n.vér  preuves insuffisantes pour le contenu d'origine
  zéros  tous les octets valent zéro (TRIM SSD possible)

Vérifié ne signifie pas comparé à un hachage d'avant suppression.
Comparez avec le vôtre si vous en disposez.

Dans l'aperçu
  Tab texte/hexa   d zone endommagée suiv.   Home End début, fin
  ! marque une zone endommagée, 0 une zone remplie de zéros.";

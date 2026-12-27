//! Korean. The left side is the English text as it stands in the code. A missing row shows English.

pub(super) const TABLE: &[(&str, &str)] = &[
    (crate::tui::help::TEXT, HELP),
    ("layout notes", "구조 참고"),
    (
        "Only the first part of the disk was searched. The last row searches all of it.",
        "디스크 앞부분만 살폈습니다. 마지막 줄에서 전체를 찾을 수 있습니다.",
    ),
    ("Names", "이름"),
    ("external", "외장"),
    (
        "change names Windows or exFAT cannot hold",
        "윈도·exFAT에 못 쓰는 이름은 바꾸기",
    ),
    (
        "Names changed to fit the destination, listed in the manifest:",
        "복구할 곳에 맞게 이름을 바꾼 파일(manifest에 적음):",
    ),
    (
        "Continued from the interrupted scan.",
        "끊긴 검사에서 이어서 했습니다.",
    ),
    (
        "The free-space search stopped at a limit, so more deleted files may exist. Run necrofs scan with a higher limit and another catalog:",
        "빈 공간 찾기가 한도에서 멈췄습니다. 지워진 파일이 더 있을 수 있습니다. 한도를 올리고 다른 목록 파일로 necrofs scan을 실행하세요:",
    ),
    (
        "An earlier full scan was interrupted. A full scan goes on from there.",
        "전에 하던 전체 검사가 끊긴 채 남아 있습니다. 전체 검사는 거기서 이어집니다.",
    ),
    (
        "The scan was stopped. Progress is kept. Start a full scan to go on.",
        "검사를 멈췄습니다. 한 만큼 남겨 두었으니 전체 검사를 다시 시작하면 이어집니다.",
    ),
    (" (unwritten)", " (안 쓰임)"),
    (" Esc close ", " Esc 닫기 "),
    (" No.", " 번호"),
    (" Reading... Esc stops ", " 읽는 중… Esc 멈춤 "),
    (" Up/Down scroll, Esc close ", " ↑↓ 넘기기 · Esc 닫기 "),
    (" [ Back to disks ]", " [ 디스크 목록으로 ]"),
    (" [ Open an image file... ]", " [ 이미지 파일 열기… ]"),
    (
        " [ Search for unlisted ext ranges... ]",
        " [ 표에 없는 ext 구간 찾기… ]",
    ),
    (" [ Type a path... ]", " [ 경로 직접 적기… ]"),
    (" files", "개"),
    ("! damaged", "! 손상"),
    ("(empty file)", "(빈 파일)"),
    ("0 no data", "0 기록 없음"),
    ("A different disk", "다른 디스크입니다"),
    (
        "A new file for full scan results. Keep it off the source disk.",
        "전체 검사 결과를 담을 새 파일입니다. 원본과 다른 디스크에 두세요.",
    ),
    (
        "A quick scan is an estimate and cannot start a recovery. A full scan records the source hash and checks each file first.",
        "빠른 검사 결과는 어림이라 그대로 복구하지 않습니다. 전체 검사가 원본 해시를 남기고 파일마다 내용을 확인한 뒤에 복구할 수 있습니다.",
    ),
    (
        "An estimate from the journal only. A file missing here may still be recoverable. A full scan also searches free space.",
        "저널만 본 어림입니다. 여기 없다고 복구할 수 없는 것은 아닙니다. 전체 검사는 빈 공간까지 살핍니다.",
    ),
    ("Apply", "적용"),
    ("Cancel", "취소"),
    ("Catalog", "목록 파일"),
    ("Change line style", "선 모양 바꾸기"),
    ("Check files from the journal", "저널에서 찾은 파일 검사"),
    (
        "Check the disk connection and free space.",
        "디스크 연결과 남은 공간을 확인하세요.",
    ),
    ("Check transactions", "저널 거래 확인"),
    (
        "Check whether the device was removed, then refresh the list.",
        "장치가 빠졌는지 보고 목록을 새로 고치세요.",
    ),
    (
        "Checking the destination...",
        "그곳에 쓸 수 있는지 확인하는 중…",
    ),
    ("Checking the range", "구간 확인"),
    ("Checking the reconnected disk", "다시 꽂은 디스크 확인"),
    ("Choose a file to view.", "볼 파일을 고르세요."),
    (
        "Choose a new or empty folder on a different disk from the source.",
        "원본과 다른 디스크에 있는 새 폴더나 빈 폴더를 고르세요.",
    ),
    (
        "Choose a range marked ext3 or ext4 on the right.",
        "오른쪽에서 ext3 또는 ext4로 표시된 구간을 고르세요.",
    ),
    ("Choose a target first.", "먼저 검사할 대상을 고르세요."),
    (
        "Choose an image file or folder. Disks are in the disk list on the first row.",
        "이미지 파일이나 폴더를 고르세요. 디스크는 첫 줄의 디스크 목록에 있습니다.",
    ),
    ("Choose target", "대상 고르기"),
    ("Clear all marks", "모든 표시 비우기"),
    ("Close", "닫기"),
    ("Commit time", "거래 시각"),
    ("Confirm target and scan", "대상 확인과 검사"),
    ("Connected disks", "연결된 디스크"),
    ("Continue", "계속"),
    ("Files:", "파일:"),
    ("LIVE", "생존"),
    ("DEL", "삭제"),
    ("PREV", "이전"),
    ("live", "생존"),
    ("del", "삭제"),
    ("prev", "이전"),
    ("ok", "정상"),
    ("live filesystem", "현재 파일시스템"),
    (
        "live: intact file currently present on the disk",
        "정상: 디스크에 현재 온전히 있는 파일 (삭제 안 됨)",
    ),
    ("live file (not deleted)", "살아있는 파일 (삭제 안 됨)"),
    ("deleted file (recovery)", "삭제된 파일 (복구 대상)"),
    (
        "earlier version of existing file",
        "살아있는 파일의 이전 판",
    ),
    (
        "This file currently exists on the filesystem (not deleted).",
        "현재 파일시스템에 살아있는 파일입니다 (삭제 안 됨).",
    ),
    ("Targeted scan", "지정 파일 검사"),
    ("Targeted scan finished", "지정 파일 검사 끝"),
    ("Find specific file (fast)", "지정 파일 빠르게 찾기"),
    (
        "Enter a path, filename, or glob (like *.docx). Skips full-source hashing and free-space carving.",
        "경로·파일 이름·무늬(*.docx 등)를 입력합니다. 원본 전체 해시와 빈 공간 찾기를 건너뜁니다.",
    ),
    (
        "Type a path, filename, or glob pattern (comma-separated for multiple). Example: /work/report.pdf or *.docx",
        "경로·파일 이름·무늬를 적으세요(여럿은 쉼표로 구분). 예: /work/report.pdf 또는 *.docx",
    ),
    ("Pattern", "이름·무늬"),
    (
        "No matching live or deleted file was found. Unnamed carved data requires a full scan.",
        "맞는 생존·삭제 파일을 찾지 못했습니다. 이름 없는 빈 공간 데이터는 전체 검사가 필요합니다.",
    ),
    (
        "Intact live and verified files go under files/. Everything else goes under files_partial/.",
        "온전한 생존 파일과 검증됨은 files/ 아래에, 나머지는 files_partial/ 아래에 따로 씁니다.",
    ),
    ("Deleted before", "지운 때 전까지"),
    ("Deleted from", "지운 때부터"),
    ("Deletion time", "지워진 때"),
    ("Deletion time unknown", "삭제 시각 모름"),
    ("Destination", "복구할 곳"),
    ("Disconnected", "연결 끊김"),
    ("Disk", "디스크"),
    ("Disk removed", "디스크가 빠졌습니다"),
    ("Do not wait", "기다리지 않기"),
    ("Down", "아래"),
    ("Elapsed", "지난 시간"),
    ("Engine message", "엔진이 알린 내용"),
    (
        "Enlarge the window to 40x12 or more.",
        "창을 40×12보다 크게 넓혀 주세요.",
    ),
    ("Enter chooses this range.", "Enter로 이 구간을 고릅니다."),
    (
        "Enter opens it read-only and lists its ranges.",
        "Enter를 누르면 읽기 전용으로 열어 구간을 보여 줍니다.",
    ),
    (
        "Enter opens, Backspace goes up",
        "Enter 열기 · Backspace 위 폴더",
    ),
    ("Esc stops", "Esc 멈춤"),
    (
        "Esc: press 1-9 or 0 for F1-F10",
        "Esc: 숫자 1-9, 0을 누르면 F1-F10",
    ),
    (
        "F5 creates a new folder here",
        "F5로 여기에 새 폴더를 만듭니다",
    ),
    ("File", "파일"),
    ("Files", "파일"),
    ("Exit", "끝"),
    ("Files found", "찾은 파일"),
    (
        "Files that were not verified are under files_partial/. They may differ from the originals. Check their damaged ranges in the manifest.",
        "검증되지 않은 파일은 files_partial/에 있습니다. 내용이 원래와 다를 수 있으니 손상 구간을 manifest에서 확인하세요.",
    ),
    ("Filter", "거르기"),
    ("Find", "찾기"),
    ("Find by name", "이름 찾기"),
    ("First", "처음"),
    ("Folder", "복구한 곳"),
    ("Found", "찾은 파일"),
    ("Found by", "찾은 방법"),
    ("Found through", "찾은 방법"),
    ("Free", "남은 공간"),
    ("Full scan", "전체 검사"),
    ("Full scan finished", "전체 검사 끝"),
    ("Full scan needed", "전체 검사가 필요합니다"),
    ("Git/Vim trace", "Git·Vim 흔적"),
    ("FAT/exFAT directory entry", "FAT·exFAT 디렉터리 항목"),
    ("APFS snapshot", "APFS 스냅샷"),
    ("APFS checkpoint", "APFS 기록 시점"),
    ("snapshot", "스냅샷"),
    ("checkpoint", "기록 시점"),
    ("Read HFS+ catalog", "HFS+ 목록 읽기"),
    ("Read HFS+ journal", "HFS+ 저널 읽기"),
    ("Check HFS+ journal candidates", "HFS+ 저널 후보 확인"),
    ("Read APFS volumes", "APFS 볼륨 읽기"),
    ("Scan APFS checkpoints", "APFS 기록 시점 살피기"),
    ("Scan leftover APFS nodes", "남은 APFS 마디 살피기"),
    ("Check APFS candidates", "APFS 후보 확인"),
    (
        "Recovered from an immutable APFS snapshot (highest confidence).",
        "바뀌지 않는 APFS 스냅샷에서 꺼낸 파일입니다(가장 높은 등급).",
    ),
    (
        "Recovered from an HFS+ journal catalog record (high confidence).",
        "HFS+ 저널에 남은 목록 기록에서 찾은 파일입니다(높은 등급).",
    ),
    (
        "Recovered from an earlier APFS container checkpoint (high confidence).",
        "이전 APFS 기록 시점(checkpoint)에서 찾은 파일입니다(높은 등급).",
    ),
    (
        "Recovered from a leftover unallocated APFS B-tree node (medium confidence).",
        "빈 자리에 남은 APFS B-tree 마디에서 찾은 파일입니다(중간 등급).",
    ),
    (
        "transparently compressed (decmpfs)",
        "투명 압축 파일(decmpfs)",
    ),
    ("resource fork", "리소스 포크"),
    ("HFS+ hard link", "HFS+ 하드 링크"),
    (
        "blocks shared with a live file or clone",
        "살아 있는 파일·복제본과 블록을 공유함",
    ),
    (
        "journal ring wrapped or partially overwritten",
        "저널이 돌아 일부가 덮였음",
    ),
    ("journal checksum failed", "저널 검사합이 맞지 않음"),
    ("decompression failed", "압축 풀기에 실패함"),
    ("NTFS MFT record", "NTFS MFT 기록"),
    ("Read MFT records", "MFT 기록 읽기"),
    ("Check deleted MFT records", "지워진 MFT 기록 검사"),
    (
        "Payload bytes are stored directly inside the MFT record.",
        "파일 내용이 MFT 기록 안에 바로 들어 있습니다.",
    ),
    (
        "The runlist is intact and corroborated by $UsnJrnl or $LogFile.",
        "데이터 구간 목록이 온전하고 $UsnJrnl 또는 $LogFile 기록과 맞습니다.",
    ),
    (
        "Only the MFT runlist survived without $UsnJrnl or $LogFile corroboration.",
        "$UsnJrnl·$LogFile 뒷받침 없이 MFT 구간 목록만 남아 있습니다.",
    ),
    (
        "NTFS candidates are reported honestly with their evidence and are never marked Ext-verified.",
        "NTFS 후보는 근거를 그대로 적으며 Ext 방식 검증됨으로 표시하지 않습니다.",
    ),
    (
        "stored inline inside the MFT record",
        "MFT 기록 안에 직접 저장됨",
    ),
    (
        "corroborated by $UsnJrnl:$J",
        "$UsnJrnl:$J 기록으로 뒷받침됨",
    ),
    ("referenced by $LogFile", "$LogFile 기록에서 참조됨"),
    (
        "MFT LSN predates the oldest $LogFile entry",
        "MFT LSN이 가장 오래된 $LogFile 기록보다 이전임",
    ),
    (
        "no $UsnJrnl or $LogFile corroboration",
        "$UsnJrnl·$LogFile 뒷받침 없음",
    ),
    ("LZNT1 compressed stream", "LZNT1 압축 스트림"),
    (
        "sparse stream with zero-filled holes",
        "빈 구간이 0인 sparse 스트림",
    ),
    (
        "named Alternate Data Stream",
        "이름 있는 대체 데이터 스트림(ADS)",
    ),
    ("EFS encrypted; key required", "EFS로 암호화됨(키 필요)"),
    (
        "parent folder MFT record was reused",
        "부모 폴더 MFT 기록이 재사용됨",
    ),
    (
        "some $ATTRIBUTE_LIST extents were missing",
        "일부 $ATTRIBUTE_LIST 확장 기록이 빠짐",
    ),
    (
        "no surviving $FILE_NAME attribute",
        "남아 있는 $FILE_NAME 속성 없음",
    ),
    ("Read folders", "폴더 읽기"),
    ("Check deleted files", "지워진 파일 검사"),
    ("Hash the whole source", "원본 전체 해시 계산"),
    ("Help", "도움말"),
    ("Image:", "이미지:"),
    ("Invert marks", "표시 뒤집기"),
    ("Is this the same disk?", "같은 디스크입니까?"),
    (
        "It may belong to another source. Enter a new file name. The existing file was not changed.",
        "다른 원본의 목록일 수 있습니다. 새 파일 이름을 적으세요. 기존 파일은 바꾸지 않았습니다.",
    ),
    (
        "Its size and first contents match the lost disk, but no serial number confirms it. It could be a copy.",
        "크기와 앞부분 내용은 빠진 디스크와 같지만 일련번호로 확인할 수 없습니다. 복제한 디스크일 수도 있습니다.",
    ),
    (
        "Its size or contents differ from the lost disk, so the work does not continue. Plug in the original disk.",
        "빠진 디스크와 크기나 내용이 달라 이어서 하지 않습니다. 원래 디스크를 다시 꽂으세요.",
    ),
    (
        "Keep the source unchanged and report the message below.",
        "원본을 그대로 두고 아래 내용을 알려 주세요.",
    ),
    (
        "Keep the source unchanged and review the message below.",
        "원본을 그대로 두고 아래 내용을 확인하세요.",
    ),
    ("Kind", "종류"),
    ("Last", "끝"),
    ("Mark", "표시"),
    ("Mark by pattern", "이름 무늬로 표시"),
    (
        "Mark files with the space bar first.",
        "복구할 파일을 스페이스로 표시하세요.",
    ),
    ("Marks carried over", "이어진 표시"),
    (
        "Marks matching files in the current list. Example: *.py",
        "지금 목록에 있는 파일 가운데 이름이 맞는 것을 표시합니다. 예: *.py",
    ),
    ("Menu", "메뉴"),
    ("Modified", "바뀐 때"),
    ("Name", "이름"),
    ("New disk connected", "새 디스크가 연결되었습니다"),
    ("Newly marked files", "새로 표시한 파일"),
    ("Next damage", "다음 손상"),
    ("No", "아님"),
    (
        "No deleted files were found.",
        "지워진 파일을 찾지 못했습니다.",
    ),
    (
        "No disks found. A disk appears here when you plug it in.",
        "연결된 디스크가 없습니다. 꽂으면 바로 나타납니다.",
    ),
    (
        "No file matches the filter. Change it with F4.",
        "조건에 맞는 파일이 없습니다. F4에서 조건을 바꾸세요.",
    ),
    (
        "No partition table and no ext filesystem were found.",
        "파티션 표도 ext 파일시스템도 찾지 못했습니다.",
    ),
    (
        "No record of when it was deleted.",
        "언제 지워졌는지 기록을 찾지 못했습니다.",
    ),
    (
        "No results yet. Press F2 to scan.",
        "아직 검사 결과가 없습니다. F2로 검사하세요.",
    ),
    (
        "No trace of deleted files in the journal or free space. Try another range or an earlier image if you have one.",
        "저널과 빈 공간 어디에서도 지워진 파일의 흔적을 찾지 못했습니다. 다른 구간이나 더 먼저 뜬 이미지가 있으면 그것을 검사하세요.",
    ),
    ("No warnings.", "경고가 없습니다."),
    ("Not found", "없는 이름"),
    (
        "Not scanned yet. Press F2 to scan.",
        "아직 검사하지 않았습니다. F2로 검사를 시작하세요.",
    ),
    ("Notes", "참고"),
    ("Notes on the disk layout", "디스크 구조 참고"),
    ("OK", "확인"),
    (
        "Only files matching every condition are shown. Marks are kept. Dates: 2026-01-31 or 2026-01-31 09:30",
        "모든 조건에 맞는 파일만 보입니다. 표시는 그대로 남습니다. 날짜: 2026-01-31 또는 2026-01-31 09:30",
    ),
    ("Open", "열기"),
    (
        "Open a disk or image on the left to list its partitions and free space here.",
        "왼쪽에서 디스크나 이미지 파일을 열면 그 안의 파티션과 빈 공간이 여기에 나옵니다.",
    ),
    (
        "Open a disk that is not listed by its path.",
        "목록에 없는 디스크의 경로를 적어 엽니다.",
    ),
    (
        "Open an image of a whole disk or of one partition.",
        "디스크 전체나 파티션 하나를 떠 둔 이미지 파일을 엽니다.",
    ),
    ("Owner", "주인"),
    ("Owner uid", "사용자 번호"),
    (
        "Part of a name, or a pattern like *.py, in every folder. n next, N previous",
        "이름의 일부나 *.py 같은 무늬. 모든 폴더에서 찾습니다. n 다음, N 이전",
    ),
    (
        "Part of it is in use. Enter lists its ranges.",
        "일부가 쓰이는 중입니다. Enter로 구간을 봅니다.",
    ),
    ("Path", "경로"),
    ("Preview", "파일 내용 보기"),
    (
        "Progress saved by a full scan is kept. Nothing unread is mixed into the results.",
        "끊기기 전에 전체 검사가 저장한 진행은 그대로 둡니다. 읽지 못한 부분을 결과에 섞지 않습니다.",
    ),
    ("Quick scan", "빠른 검사"),
    ("Quick scan (estimate)", "빠른 검사(어림)"),
    ("Quick scan finished", "빠른 검사 끝"),
    ("Quit", "끝내기"),
    ("Quit necrofs?", "necrofs를 끝낼까요?"),
    (
        "Quit with F10, then run this command:",
        "F10으로 끝낸 뒤 이 명령으로 다시 실행하세요:",
    ),
    (
        "Quit with F10. In the Start menu, right-click Terminal and choose Run as administrator. Then run this command:",
        "F10으로 끝내고, 시작 메뉴에서 터미널을 마우스 오른쪽 단추로 눌러 「관리자 권한으로 실행」을 고른 뒤 이 명령을 실행하세요:",
    ),
    ("Range not available", "고를 수 없는 구간"),
    ("Ranges on the disk", "디스크 안의 구간"),
    ("Read back and verify", "쓴 파일 다시 읽어 확인"),
    (
        "Read directly and read-only. It is never mounted and nothing is written to it.",
        "읽기 전용으로 직접 읽습니다. 마운트하지 않으며 원본에 아무것도 쓰지 않습니다.",
    ),
    ("Read filesystem layout", "파일시스템 구조 읽기"),
    ("Read journal blocks", "저널 블록 읽기"),
    (
        "Reading a disk directly needs administrator permission.",
        "디스크를 직접 읽으려면 관리자 권한이 필요합니다.",
    ),
    (
        "Reading it needs administrator rights. Enter shows how.",
        "읽으려면 관리자 권한이 필요합니다. Enter로 방법을 봅니다.",
    ),
    (
        "Reading or writing failed.",
        "읽거나 쓰는 중 오류가 났습니다.",
    ),
    ("Reading the disk layout", "디스크 구조 읽기"),
    ("Reading the disk list...", "디스크 목록을 읽는 중…"),
    ("Reading, read-only...", "읽기 전용으로 읽는 중…"),
    (
        "Reads the journal, orphan maps, free space and the full source hash. Needed for recovery. Large ranges take long.",
        "보는 것: 저널, 남은 블록 목록, 빈 공간의 내용, 원본 전체 해시. 복구에 필요하며 구간이 크면 오래 걸립니다.",
    ),
    (
        "Reads the journal, the filesystem's own change log. Skips free space and the full source hash. An estimate.",
        "보는 것: 저널(파일시스템이 남긴 변경 기록). 안 보는 것: 빈 공간, 원본 전체 해시. 결과는 어림입니다.",
    ),
    (
        "Reads the whole disk for filesystems its table does not list. Large disks take long.",
        "디스크 전체를 읽어 파티션 표에 없는 파일시스템을 찾습니다. 크면 오래 걸립니다.",
    ),
    ("Ready", "쓸 수 있음"),
    ("Recover", "복구"),
    ("Recover to:", "복구할 곳:"),
    ("Recovering", "복구"),
    (
        "Recovery failed. No result folder was created",
        "복구하지 못했습니다. 결과 폴더를 만들지 않았습니다",
    ),
    ("Recovery finished: all verified", "복구 끝: 모두 검증됨"),
    (
        "Recovery finished: nothing verified",
        "복구 끝: 검증된 파일 없음",
    ),
    (
        "Recovery finished: only some verified",
        "복구 끝: 일부만 검증됨",
    ),
    (
        "Recovery was stopped. The unfinished folder was removed and nothing was produced.",
        "복구를 멈췄습니다. 덜 쓴 폴더는 지웠고 완성된 결과는 없습니다.",
    ),
    ("Refresh", "폴더·디스크 다시 읽기"),
    (
        "Refused: same storage as the source",
        "원본과 같은 디스크라 쓸 수 없습니다",
    ),
    ("Report the message below.", "아래 내용을 알려 주세요."),
    ("Rescue", "복구"),
    ("Reverse", "거꾸로"),
    ("Run full scan", "전체 검사로"),
    ("Same disk: continue", "같은 디스크: 이어서"),
    ("Scan", "검사"),
    ("Scan warnings", "검사 경고"),
    ("Search for orphan maps", "남은 블록 목록 찾기"),
    ("Search free space", "빈 공간 살피기"),
    ("Search the disk for ext", "디스크에서 ext 찾기"),
    ("Searching the disk", "디스크 살피기"),
    ("Show all", "모두 보기"),
    ("Show results", "결과 보기"),
    ("Size", "크기"),
    ("Sort", "정렬"),
    ("Speed", "속도"),
    ("Start", "검사 시작"),
    ("Start full scan", "전체 검사 시작"),
    ("Start recovery", "복구 시작"),
    ("Starting...", "준비 중…"),
    ("State", "상태"),
    ("Stay", "계속"),
    ("Stop", "멈춤"),
    (
        "Stop the current job and quit? An unfinished recovery folder is removed.",
        "하던 일을 멈추고 끝낼까요? 덜 쓴 복구 폴더는 남기지 않습니다.",
    ),
    (
        "Stop the current job? The source is not affected.",
        "지금 하는 일을 멈출까요? 원본은 바뀌지 않습니다.",
    ),
    ("Stopping and cleaning up...", "멈추고 정리하는 중…"),
    (
        "Tab other panel · Enter choose · F1 help · F10 quit",
        "Tab 칸 옮기기 · Enter 고르기 · F1 도움말 · F10 끝",
    ),
    ("Target", "대상"),
    ("Text/hex", "글/16진수"),
    (
        "That destination was refused. It overlaps the source, is already in use, or lacks space.",
        "그곳에는 쓸 수 없습니다. 원본과 겹치거나, 이미 쓰는 곳이거나, 공간이 모자랍니다.",
    ),
    ("That path was not found.", "그 경로를 찾을 수 없습니다."),
    ("The disk is connected again.", "다시 연결했습니다."),
    (
        "The disk is read directly, so nothing needs to be mounted. Leave the disk unmounted.",
        "디스크를 직접 읽으므로 마운트할 필요가 없습니다. 복구할 디스크는 마운트하지 않은 채로 두세요.",
    ),
    (
        "The disk was disconnected. Plug it in again to continue.",
        "연결이 끊겼습니다. 다시 꽂으면 이어서 합니다.",
    ),
    (
        "The disk was disconnected. Plug it in again. It is checked before it is used.",
        "연결이 끊겼습니다. 다시 꽂으면 같은 디스크인지 확인하고 이어서 쓸 수 있습니다.",
    ),
    (
        "The job stopped on a program error. Do not use its result.",
        "프로그램 오류로 작업이 멈췄습니다. 결과를 쓰지 마세요.",
    ),
    (
        "The new disk could not be checked",
        "새 디스크를 확인하지 못했습니다",
    ),
    (
        "The owner must be a number.",
        "사용자 번호는 숫자로 적으세요.",
    ),
    (
        "The scan catalog cannot be used.",
        "검사 목록 파일을 쓸 수 없습니다.",
    ),
    ("The scan failed", "검사하지 못했습니다"),
    (
        "The scan reached a resource limit.",
        "검사가 정해진 한도에 닿아 멈췄습니다.",
    ),
    (
        "The scan was stopped. The source is unchanged.",
        "검사를 멈췄습니다. 원본은 그대로입니다.",
    ),
    (
        "The source or the result failed a check.",
        "원본이나 결과가 확인을 통과하지 못했습니다.",
    ),
    (
        "There is no Ext3/Ext4 filesystem here.",
        "여기에는 Ext3/Ext4 파일시스템이 없습니다.",
    ),
    (
        "This disk is in use, so it cannot be chosen.",
        "이 디스크는 지금 쓰이는 중이라 고를 수 없습니다.",
    ),
    (
        "This file still exists. The entry is its content before it was overwritten.",
        "이 파일은 지금도 있습니다. 여기 있는 것은 덮어쓰기 전의 옛 내용입니다.",
    ),
    (
        "This kind cannot be scanned yet.",
        "이 종류는 아직 검사하지 못합니다.",
    ),
    (
        "This kind of range is not supported. Only ext3 and ext4 can be scanned.",
        "이 구간은 아직 읽지 못하는 종류입니다. ext3·ext4 구간만 검사합니다.",
    ),
    ("This range cannot be opened", "이 구간을 열 수 없습니다"),
    ("This step about", "이 단계 남은 시간 약"),
    ("Time", "시간"),
    ("Timeline", "지워진 순서"),
    ("Timeline / files", "시간 순서 / 파일 목록"),
    ("Trace: where it came from", "추적: 어디서 온 파일인가"),
    ("Transaction", "저널 거래"),
    ("Tree / flat list", "폴더 나무 / 전체 목록"),
    ("Type a path", "경로 직접 적기"),
    (
        "Type the path of a disk or image that is not listed. It is opened read-only.",
        "목록에 없는 디스크나 이미지의 경로를 그대로 적으세요. 읽기 전용으로 엽니다.",
    ),
    (
        "Unassigned space. Choose a range marked ext.",
        "어느 구간에도 속하지 않은 빈 공간입니다. ext로 표시된 구간을 고르세요.",
    ),
    ("Unmark", "비우기"),
    ("Unmark by pattern", "이름 무늬로 표시 지우기"),
    ("Unmarked files", "표시를 지운 파일"),
    (
        "Unmarks matching files in the current list. Example: *.tmp",
        "지금 목록에서 이름이 맞는 파일의 표시를 지웁니다. 예: *.tmp",
    ),
    (
        "Unmount it, then choose it again. Scanning never needs a mount.",
        "이 디스크의 마운트를 해제(umount)한 뒤 다시 고르세요. 검사에는 마운트가 필요 없습니다.",
    ),
    ("Unreadable ranges", "못 읽은 구간"),
    (
        "Verified means consistent with the disk's records. Compare with any hashes kept from before the deletion. The source was the same before and after.",
        "검증됨은 디스크의 기록과 맞는다는 뜻입니다. 삭제 전에 적어 둔 해시가 있으면 함께 대조하세요. 원본은 복구 전후에 같았습니다.",
    ),
    ("View", "보기"),
    (
        "WARNING: bytes changed since the scan",
        "주의: 검사 때와 내용이 다름",
    ),
    ("Warnings", "경고"),
    ("Write recovered files", "복구 파일 쓰기"),
    (
        "You do not have permission to read this.",
        "읽을 권한이 없습니다.",
    ),
    (
        "Your marks carry over to the full scan.",
        "지금 표시한 파일은 전체 검사 뒤에도 이어집니다.",
    ),
    ("all files", "전체 목록"),
    ("another file with this number", "같은 번호를 쓴 다른 파일"),
    ("bad checksums", "검사합 틀림"),
    ("block copies", "블록 사본"),
    ("bytes", "바이트"),
    (
        "c back to results · Enter choose",
        "c 결과로 돌아가기 · Enter 고르기",
    ),
    ("carved", "빈공간"),
    ("checksum bad", "검사합 틀림"),
    ("checksum ok", "검사합 맞음"),
    ("committed", "끝까지 기록됨"),
    (
        "confirmed by a directory record before deletion",
        "삭제 전 폴더 기록에서 확인한 이름",
    ),
    ("deleted", "지워짐"),
    ("deletion time unknown", "삭제 시각 모름"),
    ("denied", "권한"),
    ("disconnected ", "연결 끊김 "),
    ("encrypt", "암호화"),
    ("estimated from traces", "흔적으로 추정한 이름"),
    ("estimated size", "크기는 추정"),
    ("files", "파일"),
    ("filter on, shown", "거르기 켜짐, 보임"),
    ("folder", "폴더"),
    ("found", "찾음"),
    ("found range", "찾아낸 구간"),
    ("free", "남은 공간"),
    ("unused", "빈 공간"),
    ("free space contents", "빈 공간의 내용"),
    ("in use", "쓰는중"),
    ("journal", "저널"),
    ("journal block", "저널 블록"),
    ("largest or latest first", "큰 것·최근 것 먼저"),
    ("marked", "표시"),
    ("modified", "바뀐 때"),
    ("needs", "필요"),
    ("new", "새로"),
    ("no", "불가"),
    ("no checksum", "검사합 없음"),
    ("none", "없음"),
    (
        "none yet. Choose a disk or an image file.",
        "아직 고르지 않았습니다. 디스크나 이미지 파일을 고르세요.",
    ),
    ("not committed", "끝까지 기록되지 않음"),
    ("opened read-only ", "읽기 전용으로 열림 "),
    ("orphan", "블록목록"),
    ("orphan map", "남은 블록 목록"),
    ("part", "일부"),
    ("partial", "일부"),
    (
        "partial: some ranges were reused or not found",
        "일부: 다른 파일이 덮었거나 찾지 못한 구간이 있음",
    ),
    ("partition", "파티션"),
    ("processed", "처리"),
    ("recorded size", "기록된 크기"),
    ("same bytes as the scan", "검사 때와 같은 내용"),
    ("start", "시작"),
    ("stopping the current job", "하던 일을 멈추고 정리합니다."),
    (
        "temporary: the original name was not found",
        "원래 이름을 찾지 못해 임시로 붙인 이름",
    ),
    ("tier", "근거 등급"),
    ("tx", "거래"),
    ("unknown", "모름"),
    ("unknown model", "모델 모름"),
    ("unver", "미검증"),
    ("unverified", "미확인"),
    (
        "unverified: not enough evidence for the original content",
        "미확인: 원래 내용이라고 확인할 근거가 모자람",
    ),
    ("up", "위로"),
    ("verif", "검증됨"),
    ("verified", "검증됨"),
    (
        "verified: deletion record, blocks and format all pass",
        "검증됨: 삭제 기록, 블록, 형식 검사를 모두 통과",
    ),
    ("warnings", "경고"),
    ("whole", "전체"),
    (
        "write a date like 2026-01-31.",
        "날짜를 2026-01-31 처럼 적으세요.",
    ),
    ("zeros", "0채움"),
    ("zeros only", "0뿐"),
    (
        "zeros: every byte reads as zero, possibly trimmed",
        "0뿐: 내용이 모두 0으로 읽힘. 지워졌을 수 있음",
    ),
    ("■ Damaged ranges", "■ 손상 구간"),
    ("■ Deletion", "■ 삭제 기록"),
    ("■ File", "■ 파일"),
    (
        "■ Location: file block → disk block",
        "■ 디스크 위치: 파일 블록 → 디스크 블록",
    ),
    (
        "■ Location: file cluster → disk cluster",
        "■ 디스크 위치: 파일 클러스터 → 디스크 클러스터",
    ),
    ("■ How the file was found", "■ 찾은 방법"),
    (
        "The deleted entry records where all of its clusters were. Nothing records whether they still hold its bytes.",
        "지워진 항목에 클러스터 위치가 모두 적혀 있습니다. 그 자리에 아직 이 파일 내용이 있는지는 아무 기록도 없습니다.",
    ),
    (
        "Only the first cluster is recorded. The others are assumed to follow it. This is a guess.",
        "첫 클러스터만 적혀 있고 나머지는 바로 뒤에 이어진다고 가정했습니다. 짐작입니다.",
    ),
    (
        "FAT and exFAT keep no journal and no deletion time, so no file is verified.",
        "FAT와 exFAT에는 저널도 삭제 시각도 없어서 확인됨으로 표시하는 파일은 없습니다.",
    ),
    (
        "clusters assumed to be consecutive",
        "클러스터가 이어져 있다고 가정함",
    ),
    (
        "cluster chain left in the FAT, not confirmed",
        "FAT에 남은 클러스터 연결을 따름(확인 안 됨)",
    ),
    (
        "stored in one piece, as the entry records",
        "항목 기록대로 한 덩어리로 저장됨",
    ),
    ("listed in a deleted folder", "지워진 폴더 안에 있었음"),
    (
        "some clusters now belong to a live file",
        "일부 클러스터를 지금 다른 파일이 씀",
    ),
    (
        "some clusters are marked in use",
        "일부 클러스터가 사용 중으로 표시됨",
    ),
    (
        "the FAT copies differ along its chain",
        "이 파일의 연결 구간에서 FAT 사본끼리 다름",
    ),
    (
        "time stored without a time zone, shown as UTC",
        "시간대 없이 저장된 시각이라 UTC로 보임",
    ),
    (
        "the end was never written and reads as zeros",
        "끝부분은 쓰인 적이 없어 0으로 읽힘",
    ),
    (
        "the clusters run past the end of the volume",
        "클러스터가 볼륨 끝을 넘어감",
    ),
    ("Now used by:", "지금 이 자리를 쓰는 파일:"),
    ("■ Name evidence", "■ 이름의 출처"),
    ("■ Older copies of", "■ 옛 판"),
    (
        "■ Other results for this number or path",
        "■ 같은 번호·경로의 다른 결과",
    ),
    (
        "■ Ranges filled with zeros",
        "■ 기록이 없어 0으로 채운 구간",
    ),
    ("■ Related warnings", "■ 관련 경고"),
];

const HELP: &str = "\
순서
  1. 대상 고르기: 왼쪽에서 디스크·이미지, 오른쪽에서 ext 구간을 고릅니다.
  2. 검사(F2): 빠른 검사는 저널만, 전체 검사는 빈 공간까지 봅니다.
  3. 파일을 살펴보고(F3) 스페이스로 표시합니다.
  4. 복구(F5): 원본과 다른 디스크의 새 폴더에 씁니다.

디스크는 마운트하지 않고 읽기 전용으로 직접 읽습니다.
복구가 끝날 때까지 원본 디스크를 쓰거나 마운트하지 마세요.

키
  F1 ? 도움말        F2 s 검사         F3 v 내용 보기
  F4 f 거르기        F5 x 복구         F6 t 시간 순서
  F7 / 이름 찾기     F8 u 표시 비우기  F9 m 메뉴
  F10 q 끝           c 대상 고르기     l 나무/목록
  o 정렬             w 검사 경고       L 한국어/English
  Tab 칸 옮기기      Enter 들어가기    Backspace 위 폴더
  스페이스·Insert 표시   + - 무늬로 표시·지우기   * 뒤집기
  n N 다음·이전 찾기     r 폴더와 디스크 다시 읽기

F키가 안 되면 Esc를 누른 뒤 숫자를 누르세요. Esc 5 = F5, Esc 0 = F10

상태
  정상    디스크에 현재 온전히 있는 파일 (삭제 안 됨)
  검증됨  삭제 기록, 디스크 블록, 파일 형식 검사를 모두 통과
  일부    다른 파일이 덮었거나 찾지 못한 구간이 있음
  미검증  원래 내용이라고 확인할 근거가 모자람
  0채움   내용이 모두 0으로 읽힘. SSD가 지웠을 수 있음

검증됨도 삭제 전 해시와 대조한 것은 아닙니다. 해시가 있으면 비교하세요.

내용 보기에서
  Tab 글/16진수    d 다음 손상 구간    Home End 처음·끝
  줄 앞의 ! 는 손상, 0 은 디스크 기록이 없어 0으로 채운 곳입니다.";

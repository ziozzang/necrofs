# Try necrofs on a real disk device: a VHD made here, attached read-only without a drive letter.
#
#   $env:NECROFS_DEVICE_TEST = 'throwaway-machine'; ./scripts/device_test_windows.ps1 [-Headless | -Unplug | -InUse]
#
#   (none)     a partition of an attached disk is inspected, scanned and recovered
#   -Headless  the same for a disk without a partition table and primary superblock
#   -Unplug    the disk is taken away during a scan, attached again and scanned again,
#              and an interrupted full scan goes on from its progress file
#   -InUse     C: is judged to be in use under each of its names. Windows is only asked
#              about it; no byte of it is read
#
# This attaches and detaches a virtual disk and needs an administrator terminal. It
# refuses to run unless NECROFS_DEVICE_TEST says the machine is a throwaway test machine.
# Build first: cargo build --release --bin necrofs --example portable_tool
param([switch]$Headless, [switch]$Unplug, [switch]$InUse)
$ErrorActionPreference = 'Stop'
# necrofs reports progress on its error stream. That is not a failure.
$PSNativeCommandUseErrorActionPreference = $false

if ($env:NECROFS_DEVICE_TEST -ne 'throwaway-machine') {
    Write-Host 'refusing to run: this attaches a virtual disk as administrator.'
    Write-Host 'On a throwaway test machine only, set NECROFS_DEVICE_TEST=throwaway-machine.'
    exit 2
}

$bin = if ($env:NECROFS_BIN) { $env:NECROFS_BIN } else { 'target\release\necrofs.exe' }
$tool = if ($env:NECROFS_TOOL) { $env:NECROFS_TOOL } else { 'target\release\examples\portable_tool.exe' }
$work = Join-Path ([IO.Path]::GetTempPath()) ("necrofs-device-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$vhd = $null

function Attach([string]$path) {
    $image = Mount-DiskImage -ImagePath $path -Access ReadOnly -NoDriveLetter -PassThru
    $number = ($image | Get-DiskImage).Number
    if ($null -eq $number) { $number = (Get-DiskImage -ImagePath $path).Number }
    return "\\.\PhysicalDrive$number"
}

function Run([string[]]$arguments, [int]$expect = 0) {
    $output = & $bin @arguments 2>&1
    $code = $LASTEXITCODE
    $text = ($output | Out-String)
    if ($code -ne $expect) {
        Write-Host $text
        throw "necrofs $($arguments -join ' ') ended with $code, expected $expect"
    }
    return $text
}

try {
    if ($InUse) {
        # The system volume by drive letter, by volume name and by the disk it is on.
        # Every spelling must lead to the same disk, and doctor must still end with 0.
        $volume = Get-CimInstance Win32_Volume -Filter "DriveLetter='C:'"
        $number = (Get-Partition -DriveLetter C).DiskNumber
        foreach ($name in @('C:', '\\.\C:', $volume.DeviceID, "\\.\PhysicalDrive$number")) {
            Write-Host "asking about $name"
            $report = Run @('doctor', '--source', $name)
            Write-Host $report
            if ($report -notmatch '"ready":false') { throw "$name was judged to be free" }
            if ($report -notmatch [regex]::Escape("PhysicalDrive$number")) { throw "$name did not lead to disk $number" }
            if ($report -notmatch [regex]::Escape('C:\\')) { throw "the reason does not name C:" }
        }
        Write-Host 'PASS: C: is judged to be in use under each of its names.'
        exit 0
    }

    if ($Headless) {
        $vhd = Join-Path $work 'headless.vhd'
        & $tool make-disk $vhd --vhd --headless
        if ($LASTEXITCODE -ne 0) { throw 'could not make the disk image' }
        $before = (Get-FileHash $vhd -Algorithm SHA256).Hash
        $dev = Attach $vhd
        $regions = Run @('devices', '--source', $dev)
        Write-Host $regions
        if ($regions -notmatch 'PRIMARY_SUPERBLOCK_MISSING') { throw 'the filesystem was not traced from its backups' }
        $seen = Run @('inspect', '--source', $dev, '--offset', '2097152', '--json')
        if ($seen -notmatch '"superblock_source":"backup in group') { throw 'the backup superblock was not used' }
        $catalog = Join-Path $work 'case.sqlite'
        $out = Join-Path $work 'out'
        Run @('dump', '--source', $dev, '--offset', '2097152', '--catalog', $catalog, '--target', $out) | Out-Null
        & $tool verify $out --headless
        if ($LASTEXITCODE -ne 0) { throw 'recovered files differ' }
        Dismount-DiskImage -ImagePath $vhd | Out-Null
        $after = (Get-FileHash $vhd -Algorithm SHA256).Hash
        $vhd = $null
        if ($before -ne $after) { throw "the virtual disk changed: $before -> $after" }
        Write-Host 'PASS: recovered through a backup superblock from a disk without a partition table.'
        exit 0
    }

    if (-not $Unplug) {
        $vhd = Join-Path $work 'disk.vhd'
        & $tool make-disk $vhd --vhd
        if ($LASTEXITCODE -ne 0) { throw 'could not make the disk image' }
        $before = (Get-FileHash $vhd -Algorithm SHA256).Hash
        $dev = Attach $vhd
        Write-Host "attached as $dev"

        $devices = Run @('devices')
        if ($devices -notmatch [regex]::Escape($dev.Replace('\', '\\'))) {
            Write-Host $devices
            throw 'the attached disk is missing from the device list'
        }
        $regions = Run @('devices', '--source', $dev)
        Write-Host $regions
        if ($regions -notmatch '"fs":"ext4"') { throw 'the Ext4 partition was not recognized' }
        if ($regions -notmatch '"mounted":false') { throw 'the disk was judged to be in use' }

        # Without a choice the tool must ask for one, not guess.
        $refused = Run @('inspect', '--source', $dev) 2
        if ($refused -notmatch '--partition 2') { throw 'the refusal does not name the partition' }

        Write-Host (Run @('inspect', '--source', $dev, '--partition', '2', '--json'))
        Write-Host (Run @('scan', '--quick', '--source', $dev, '--partition', '2', '--json'))
        $catalog = Join-Path $work 'case.sqlite'
        Write-Host (Run @('scan', '--source', $dev, '--partition', '2', '--catalog', $catalog, '--json'))
        $out = Join-Path $work 'out'
        Run @('dump', '--source', $dev, '--partition', '2', '--catalog', $catalog, '--target', $out) | Out-Null
        & $tool verify $out
        if ($LASTEXITCODE -ne 0) { throw 'recovered files differ' }

        # When Windows gives the Ext partition a volume name, that name alone must lead to
        # the same filesystem: no --partition, and offsets counted from the partition.
        $number = [int]($dev -replace '\D', '')
        $names = @((Get-Partition -DiskNumber $number -PartitionNumber 2).AccessPaths | Where-Object { $_ -like '\\?\Volume*' })
        if ($names.Count -gt 0) {
            Write-Host "the Ext partition is $($names[0])"
            Run @('inspect', '--source', $names[0], '--json') | Out-Null
            $inside = Run @('devices', '--source', $names[0])
            if ($inside -notmatch '"fs":"ext4"' -or $inside -match '"start":2097152') { throw 'the volume name leads to the wrong place' }
        } else {
            Write-Host 'Windows gives this Ext partition no volume name.'
        }

        Dismount-DiskImage -ImagePath $vhd | Out-Null
        $after = (Get-FileHash $vhd -Algorithm SHA256).Hash
        $vhd = $null
        if ($before -ne $after) { throw "the virtual disk changed: $before -> $after" }
        Write-Host 'PASS: recovered through the device path. The virtual disk is unchanged.'
        exit 0
    }

    # A disk large enough that hashing it takes several seconds.
    $vhd = Join-Path $work 'big.vhd'
    & $tool make-disk $vhd --vhd --pad-mib 3072
    if ($LASTEXITCODE -ne 0) { throw 'could not make the disk image' }
    $length = (64 + 3072) * 1024 * 1024
    $dev = Attach $vhd
    $earlier = Join-Path $work 'before.json'
    Run @('devices', '--source', $dev) | Set-Content -Path $earlier -Encoding utf8

    $interrupted = Join-Path $work 'interrupted.sqlite'
    $scan = Start-Process -FilePath $bin -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $work 'interrupted.json') `
        -RedirectStandardError (Join-Path $work 'interrupted.txt') `
        -ArgumentList @('scan', '--source', $dev, '--offset', '2097152', '--length', "$length", '--catalog', $interrupted, '--json')
    # Keep the process handle, or the exit code is lost once the process ends.
    $null = $scan.Handle
    Start-Sleep -Seconds 2
    Dismount-DiskImage -ImagePath $vhd | Out-Null
    $scan.WaitForExit()
    Get-Content (Join-Path $work 'interrupted.txt') | Write-Host
    if ($scan.ExitCode -ne 23) {
        throw "a scan of an unplugged disk ended with $($scan.ExitCode), expected 23 (source gone)"
    }
    if (Test-Path $interrupted) { throw 'an interrupted scan left a catalog behind' }

    $dev = Attach $vhd
    Write-Host "attached again as $dev"
    $again = Run @('devices', '--source', $dev, '--same-as', $earlier)
    if ($again -match '"same_disk":"different"') { throw 'the same disk was judged to be a different one' }
    $catalog = Join-Path $work 'resumed.sqlite'
    $resumed = Run @('scan', '--source', $dev, '--offset', '2097152', '--length', "$length", '--catalog', $catalog, '--json')
    Write-Host $resumed
    if ($resumed -notmatch '"candidates":9' -or $resumed -notmatch '"verified":9') {
        throw 'the scan after plugging in again does not match an uninterrupted scan'
    }
    $out = Join-Path $work 'out'
    Run @('dump', '--source', $dev, '--offset', '2097152', '--length', "$length", '--catalog', $catalog, '--target', $out) | Out-Null
    & $tool verify $out
    if ($LASTEXITCODE -ne 0) { throw 'recovered files differ' }

    # Take the disk away again, this time after the scan has kept its progress
    # (while it hashes the source a second time). The same command then goes on from there.
    # --agent writes every step of the progress to standard output.
    $catalog = Join-Path $work 'continued.sqlite'
    $scan = Start-Process -FilePath $bin -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $work 'cut.json') `
        -RedirectStandardError (Join-Path $work 'cut.txt') `
        -ArgumentList @('scan', '--source', $dev, '--offset', '2097152', '--length', "$length", '--catalog', $catalog, '--agent')
    $null = $scan.Handle
    $second = '(?s)"phase":"free_block_sweep".*"phase":"source_hash_bytes"'
    for ($i = 0; $i -lt 1200; $i++) {
        if ((Get-Content -Raw (Join-Path $work 'cut.json') -ErrorAction SilentlyContinue) -match $second) { break }
        Start-Sleep -Milliseconds 100
    }
    Dismount-DiskImage -ImagePath $vhd | Out-Null
    $scan.WaitForExit()
    if ($scan.ExitCode -ne 23) {
        Get-Content (Join-Path $work 'cut.txt') | Write-Host
        throw "the second unplugged scan ended with $($scan.ExitCode), expected 23 (source gone)"
    }
    if (-not (Test-Path "$catalog.progress")) { throw 'the progress file is gone' }
    $dev = Attach $vhd
    Write-Host "attached a third time as $dev"
    $continued = Run @('scan', '--source', $dev, '--offset', '2097152', '--length', "$length", '--catalog', $catalog, '--json')
    Write-Host $continued
    if ($continued -notmatch '"resumed":true' -or $continued -notmatch '"verified":9') {
        throw 'the interrupted scan did not go on from its progress'
    }
    Dismount-DiskImage -ImagePath $vhd | Out-Null
    $vhd = $null
    Write-Host 'PASS: unplugging stopped the scan with exit code 23, the scan after plugging in again matches, and an interrupted scan went on.'
    exit 0
}
finally {
    if ($vhd) { Dismount-DiskImage -ImagePath $vhd -ErrorAction SilentlyContinue | Out-Null }
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

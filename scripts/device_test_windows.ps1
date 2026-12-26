# Try necrofs on a real disk device: a VHD made here, attached read-only without a drive letter.
#
#   $env:NECROFS_DEVICE_TEST = 'throwaway-machine'; ./scripts/device_test_windows.ps1 [-Unplug]
#
# This attaches and detaches a virtual disk and needs an administrator terminal. It
# refuses to run unless NECROFS_DEVICE_TEST says the machine is a throwaway test machine.
# Build first: cargo build --release --bin necrofs --example portable_tool
param([switch]$Unplug)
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
    Dismount-DiskImage -ImagePath $vhd | Out-Null
    $vhd = $null
    Write-Host 'PASS: unplugging stopped the scan with exit code 23, and the scan after plugging in again matches.'
    exit 0
}
finally {
    if ($vhd) { Dismount-DiskImage -ImagePath $vhd -ErrorAction SilentlyContinue | Out-Null }
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

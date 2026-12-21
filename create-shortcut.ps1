$ErrorActionPreference = 'Stop'
$base = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $base

$candidates = @(
    (Join-Path $base 'target\release\dns-pilot.exe'),
    (Join-Path $base 'dns-pilot.exe')
)
$exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $exe) {
    $cargo = $null
    $cmd = Get-Command cargo -ErrorAction SilentlyContinue
    if ($cmd) {
        $cargo = $cmd.Source
    } elseif (Test-Path (Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe')) {
        $cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
        $env:PATH = (Join-Path $env:USERPROFILE '.cargo\bin') + ';' + $env:PATH
    }

    if (-not $cargo) {
        Write-Host 'ERROR: cargo.exe not found in PATH or %USERPROFILE%\.cargo\bin!' -ForegroundColor Red
        Write-Host 'Install Rust from https://rustup.rs/ and run Create-Shortcut.bat again.' -ForegroundColor Yellow
        Read-Host 'Press Enter to exit'
        exit 1
    }

    Write-Host ('Using cargo: ' + $cargo) -ForegroundColor DarkGray
    Write-Host 'Building dns-pilot.exe...' -ForegroundColor Cyan
    & $cargo build --release
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'ERROR: cargo build --release failed!' -ForegroundColor Red
        Read-Host 'Press Enter to exit'
        exit 1
    }
    $exe = Join-Path $base 'target\release\dns-pilot.exe'
}

if (-not (Test-Path $exe)) {
    Write-Host 'ERROR: dns-pilot.exe not found after build!' -ForegroundColor Red
    Read-Host 'Press Enter to exit'
    exit 1
}

$lnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'DNS Pilot.lnk'
$ws = New-Object -ComObject WScript.Shell
$s = $ws.CreateShortcut($lnk)
$s.TargetPath = $exe
$s.WorkingDirectory = Split-Path $exe
$s.Description = 'DNS Pilot'
$s.Save()

$bytes = [System.IO.File]::ReadAllBytes($lnk)
$bytes[0x15] = $bytes[0x15] -bor 0x20
[System.IO.File]::WriteAllBytes($lnk, $bytes)

Write-Host ('OK! Shortcut created: ' + $lnk) -ForegroundColor Green
Write-Host 'Launching DNS Pilot...' -ForegroundColor Cyan
Start-Process -FilePath $exe -WorkingDirectory (Split-Path $exe) -Verb RunAs

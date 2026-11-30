# start_all.ps1 -- after a reboot: start Docker Desktop, wait for it, start the UI hidden, open the browser.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$wslRepo = '/mnt/' + $repo.Substring(0,1).ToLower() + ($repo.Substring(2) -replace '\','/')
$url = 'http://127.0.0.1:8000/'

function Test-Docker { docker info *> $null; return ($LASTEXITCODE -eq 0) }

if (-not (Test-Docker)) {
    Write-Host 'Starting Docker Desktop...'
    Start-Process 'C:\Program Files\Docker\Docker\Docker Desktop.exe'
    $deadline = (Get-Date).AddMinutes(3)
    while (-not (Test-Docker)) {
        if ((Get-Date) -gt $deadline) {
            Write-Host 'ERROR: Docker did not become ready within 3 minutes. Open Docker Desktop, fix any error it shows, then run this again.' -ForegroundColor Red
            Read-Host 'Press Enter to close'; exit 1
        }
        Start-Sleep 3
    }
}
Write-Host 'Docker is ready. Starting the UI...'
Start-Process wsl.exe -WindowStyle Hidden -ArgumentList '-d','Ubuntu','-u','root','--','bash',"$wslRepo/scripts/start_ui_full.sh"

$deadline = (Get-Date).AddMinutes(3)
while ($true) {
    try { if ((Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 5).StatusCode -eq 200) { break } } catch {}
    if ((Get-Date) -gt $deadline) {
        Write-Host "ERROR: the UI did not answer at $url within 3 minutes. Run 'bash scripts/start_ui_full.sh' in Git Bash to see why." -ForegroundColor Red
        Read-Host 'Press Enter to close'; exit 1
    }
    Start-Sleep 3
}
Start-Process $url

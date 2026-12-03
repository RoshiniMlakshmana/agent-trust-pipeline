# start_all.ps1 -- start Docker Desktop, wait for it, start WSL, make sure the UI service is up, confirm http://127.0.0.1:8000/
# answers 200, open the browser. Run it fresh any time (after a reboot, or after every terminal was closed):
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start_all.ps1
# The UI is the permanent, enabled systemd unit atp-ui-web (created/refreshed by scripts/start_ui_full.sh): it survives this
# window closing. A hidden `wsl ... sleep infinity` keeps the Ubuntu distro running so Windows does not shut WSL down while idle.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$wslRepo = '/mnt/' + $repo.Substring(0,1).ToLower() + ($repo.Substring(2) -replace '\\','/')
$url = 'http://127.0.0.1:8000/'

function Test-Docker { docker info *> $null; return ($LASTEXITCODE -eq 0) }
function Fail($msg) { Write-Host "ERROR: $msg" -ForegroundColor Red; Read-Host 'Press Enter to close'; exit 1 }

if (-not (Test-Docker)) {
    Write-Host 'Starting Docker Desktop...'
    Start-Process 'C:\Program Files\Docker\Docker\Docker Desktop.exe'
    $deadline = (Get-Date).AddMinutes(3)
    while (-not (Test-Docker)) {
        if ((Get-Date) -gt $deadline) { Fail 'Docker did not become ready within 3 minutes. Open Docker Desktop, fix any error it shows, then run this again.' }
        Start-Sleep 3
    }
}
Write-Host 'Docker is ready. Starting WSL and the UI service...'

# keep the distro alive (hidden, one copy); the marker name lets us find it again
wsl.exe -d Ubuntu -u root -- bash -c 'pgrep -f atp-keepalive >/dev/null' 2>$null
if ($LASTEXITCODE -ne 0) {
    Start-Process wsl.exe -WindowStyle Hidden -ArgumentList '-d','Ubuntu','-u','root','--','bash','-c','exec -a atp-keepalive sleep infinity'
    Start-Sleep 2
}
# create/refresh the permanent unit, enable it and start it; returns when the UI answers (or fails with the reason)
Start-Process wsl.exe -WindowStyle Hidden -Wait -RedirectStandardError (Join-Path $env:TEMP "atp-ui-start.err") -ArgumentList '-d','Ubuntu','-u','root','--','bash',"$wslRepo/scripts/start_ui_full.sh"

$deadline = (Get-Date).AddMinutes(3)
while ($true) {
    try { if ((Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 5).StatusCode -eq 200) { break } } catch {}
    if ((Get-Date) -gt $deadline) { Fail "the UI did not answer 200 at $url within 3 minutes. Run 'wsl -d Ubuntu -u root -- journalctl -u atp-ui-web -n 50' to see why." }
    Start-Sleep 3
}
Write-Host "UI answers 200 at $url"
Start-Process $url

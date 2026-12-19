param(
    [ValidateSet("simulazione", "reale")]
    [string]$Modalita = "reale",
    [string]$Rete = "",
    [ValidateScript({ $_ -in @("veloce", "top100", "top1000", "tutte") -or $_ -match '^[0-9]+([,-][0-9]+)*$' })]
    [string]$Porte = "top100",
    [switch]$Cve = $true,
    [int]$MaxCve = 5,
    [switch]$SoloNonPc,
    [switch]$IncludiDubbi,
    [switch]$IncludiMe,
    [switch]$Sudo = $true,
    [switch]$SalvaCsv,
    [string]$VmName = "VM Kali",
    [string]$VmUser = "",
    [string]$VmIp = ""
)

$ErrorActionPreference = "Stop"

$localCfgPath = Join-Path $PSScriptRoot "run_scan.local.json"
if (Test-Path $localCfgPath) {
    try {
        $cfg = Get-Content $localCfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $VmUser -and $cfg.VmUser) { $VmUser = [string]$cfg.VmUser }
        if (-not $PSBoundParameters.ContainsKey("VmName") -and $cfg.VmName) { $VmName = [string]$cfg.VmName }
    } catch { }
}
if (-not $VmUser -and $env:LANVULNSCAN_USER) { $VmUser = $env:LANVULNSCAN_USER }
if (-not $VmUser) { $VmUser = "kali" }

# 1. Rileva IP della VM tramite VirtualBox Guest Additions se non specificato
if (-not $VmIp) {
    $vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
    if (-not (Test-Path $vbox)) {
        Write-Error "VBoxManage.exe non trovato. Specifica -VmIp manualmente."
        exit 1
    }
    $propOut = & $vbox guestproperty get $VmName "/VirtualBox/GuestInfo/Net/0/V4/IP" 2>&1
    if ($LASTEXITCODE -ne 0 -or ($propOut -notmatch 'Value:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)')) {
        Write-Error "Impossibile rilevare l'IP di '$VmName'. Verifica che la VM sia accesa con Guest Additions attive o passa -VmIp."
        exit 1
    }
    $VmIp = $Matches[1]
}

Write-Host "[*] Target VM: $VmUser@$VmIp ($VmName)" -ForegroundColor Cyan

$localScript = Join-Path $PSScriptRoot "lanvulnscan.py"
if (-not (Test-Path $localScript)) {
    Write-Error "File non trovato: $localScript"
    exit 1
}

$sshOpts = @("-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10")

# 2. Sincronizza lanvulnscan.py sulla VM (autenticazione tramite Bitwarden SSH Agent)
Write-Host "[*] Sincronizzazione lanvulnscan.py sulla VM..." -ForegroundColor Cyan
& scp.exe @sshOpts $localScript "${VmUser}@${VmIp}:/home/${VmUser}/lanvulnscan.py"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Errore durante scp di lanvulnscan.py."
    exit $LASTEXITCODE
}

# 3. Prepara percorsi esatti per il report
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$docxName = "report_${Modalita}_${ts}.docx"
$remoteDir = "/home/$VmUser/reports"
$remoteDocx = "$remoteDir/$docxName"

$pyArgs = @(
    "/home/$VmUser/lanvulnscan.py",
    "--modalita", $Modalita,
    "--porte", $Porte,
    "--max-cve", $MaxCve,
    "--out-docx", $remoteDocx
)
if ($Rete) { $pyArgs += @("--rete", $Rete) }
if ($Cve) { $pyArgs += "--cve" }
if ($SoloNonPc) { $pyArgs += "--solo-non-pc" }
if ($IncludiDubbi) { $pyArgs += "--includi-dubbi" }
if ($IncludiMe) { $pyArgs += "--includi-me" }

$remoteCsv = ""
$remoteCveCsv = ""
if ($SalvaCsv) {
    $remoteCsv = "$remoteDir/report_${Modalita}_${ts}.csv"
    $remoteCveCsv = "$remoteDir/report_cve_${Modalita}_${ts}.csv"
    $pyArgs += @("--out", $remoteCsv, "--out-cve", $remoteCveCsv)
}

$useSudo = [bool]$Sudo
if ($Modalita -eq "simulazione" -and -not $PSBoundParameters.ContainsKey("Sudo")) {
    $useSudo = $false
}
$runner = if ($useSudo) { "sudo python3" } else { "python3" }
$remoteCmd = "mkdir -p $remoteDir && $runner " + ($pyArgs -join " ")

# 4. Esegui scansione sulla VM via SSH interattivo (-t per eventuale password sudo)
Write-Host "[*] Avvio scansione ($Modalita, porte: $Porte)..." -ForegroundColor Cyan
& ssh.exe -t @sshOpts "${VmUser}@${VmIp}" $remoteCmd
if ($LASTEXITCODE -ne 0) {
    Write-Error "Scansione terminata con errore (exit code $LASTEXITCODE)."
    exit $LASTEXITCODE
}

# 5. Scarica solo il report Word esatto (e CSV opzionali) su Windows
$localReportsDir = Join-Path $PSScriptRoot "reports"
New-Item -ItemType Directory -Force -Path $localReportsDir | Out-Null

Write-Host "[*] Download report Word su Windows..." -ForegroundColor Cyan
& scp.exe @sshOpts "${VmUser}@${VmIp}:$remoteDocx" "$localReportsDir\"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Errore durante il download di $remoteDocx."
    exit $LASTEXITCODE
}

if ($SalvaCsv) {
    & scp.exe @sshOpts "${VmUser}@${VmIp}:$remoteCsv" "$localReportsDir\" 2>$null
    & scp.exe @sshOpts "${VmUser}@${VmIp}:$remoteCveCsv" "$localReportsDir\" 2>$null
}

$localDocx = Join-Path $localReportsDir $docxName
Write-Host "[OK] Report pronto: $localDocx" -ForegroundColor Green

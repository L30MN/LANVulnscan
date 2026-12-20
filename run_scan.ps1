param(
    [ValidateSet("simulazione", "reale")]
    [string]$Modalita = "reale",
    [string]$Rete = "",
    [ValidateScript({ $_ -in @("veloce", "top100", "top1000", "tutte") -or $_ -match '^[0-9]+([,-][0-9]+)*$' })]
    [string]$Porte = "top100",
    [switch]$Cve = $true,
    [ValidateRange(1, 50)]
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

function ConvertTo-ShSingleQuoted {
    param([Parameter(Mandatory)][string]$Value)
    return "'" + $Value.Replace("'", "'\''") + "'"
}

function Test-ValidIpv4 {
    param([string]$Value)
    $parsed = $null
    return [System.Net.IPAddress]::TryParse($Value, [ref]$parsed) -and
        $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
        $parsed.ToString() -eq $Value
}

function Test-ValidTargetToken {
    param([string]$Token)
    if (-not $Token) { return $false }
    if ($Token -match '[;&|$`''"()<>\\\x00-\x1F]') { return $false }
    if (Test-ValidIpv4 $Token) { return $true }
    if ($Token -match '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') {
        $prefix = [int]$Matches[2]
        return (Test-ValidIpv4 $Matches[1]) -and $prefix -ge 0 -and $prefix -le 32
    }
    if ($Token -match '^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3})$') {
        $endOctet = [int]$Matches[2]
        return (Test-ValidIpv4 $Matches[1]) -and $endOctet -ge 0 -and $endOctet -le 255
    }
    return $Token -match '^[a-zA-Z0-9.-]+$'
}

$localCfgPath = Join-Path $PSScriptRoot "run_scan.local.json"
if (Test-Path $localCfgPath) {
    try {
        $cfg = Get-Content $localCfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $VmUser -and $cfg.VmUser) { $VmUser = [string]$cfg.VmUser }
        if (-not $PSBoundParameters.ContainsKey("VmName") -and $cfg.VmName) { $VmName = [string]$cfg.VmName }
    } catch {
        Write-Warning "Impossibile leggere run_scan.local.json: $_"
    }
}
if (-not $VmUser -and $env:LANVULNSCAN_USER) { $VmUser = $env:LANVULNSCAN_USER }
if (-not $VmUser) { $VmUser = "kali" }

# Validazione rigorosa degli input prima di qualsiasi comando esterno
if ($VmUser -notmatch '^[a-zA-Z0-9._-]+$') {
    Write-Error "VmUser non valido ('$VmUser'). Sono ammessi solo lettere, cifre, '.', '_' e '-'."
    exit 1
}
if (-not $VmIp -and (-not $VmName -or $VmName -match '[\x00-\x1F]')) {
    Write-Error "VmName non valido ('$VmName')."
    exit 1
}
if ($VmIp -and -not ((Test-ValidIpv4 $VmIp) -or ($VmIp -match '^[a-zA-Z0-9.-]+$'))) {
    Write-Error "VmIp non valido ('$VmIp'). Specifica un indirizzo IPv4 o hostname valido."
    exit 1
}
if ($Rete) {
    $reteTokens = $Rete -split '[\s,]+' | Where-Object { $_ -ne "" }
    if (-not $reteTokens -or ($reteTokens | Where-Object { -not (Test-ValidTargetToken $_) })) {
        Write-Error "Parametro -Rete non valido ('$Rete'). Usa IPv4, CIDR, range o hostname separati da virgola/spazio."
        exit 1
    }
}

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
    if (-not (Test-ValidIpv4 $VmIp)) {
        Write-Error "IP rilevato da VBoxManage non valido: '$VmIp'."
        exit 1
    }
}

Write-Host "[*] Target VM: $VmUser@$VmIp ($VmName)" -ForegroundColor Cyan

$localScript = Join-Path $PSScriptRoot "lanvulnscan.py"
if (-not (Test-Path $localScript)) {
    Write-Error "File non trovato: $localScript"
    exit 1
}
$localPkgDir = Join-Path $PSScriptRoot "lanvulnscan"
if (-not (Test-Path $localPkgDir -PathType Container)) {
    Write-Error "Cartella package non trovata: $localPkgDir"
    exit 1
}

$sshOpts = @("-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10")

# 2. Sincronizza lanvulnscan.py e il package lanvulnscan/ sulla VM (autenticazione tramite Bitwarden SSH Agent)
Write-Host "[*] Sincronizzazione lanvulnscan.py e lanvulnscan/ sulla VM..." -ForegroundColor Cyan
& scp.exe -r @sshOpts $localScript $localPkgDir "${VmUser}@${VmIp}:/home/${VmUser}/"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Errore durante scp di lanvulnscan.py e lanvulnscan/."
    exit $LASTEXITCODE
}

# 3. Prepara percorsi esatti per il report (data e orario leggibili)
$ts = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
$docxName = "report_${Modalita}_${ts}.docx"
$csvName = "report_${Modalita}_${ts}.csv"
$cveCsvName = "report_cve_${Modalita}_${ts}.csv"
$remoteDir = "/home/$VmUser/reports"
$remoteDocx = "$remoteDir/$docxName"

$pyArgs = @(
    "/home/$VmUser/lanvulnscan.py",
    "--modalita", $Modalita,
    "--porte", $Porte,
    "--max-cve", [string]$MaxCve,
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
    $remoteCsv = "$remoteDir/$csvName"
    $remoteCveCsv = "$remoteDir/$cveCsvName"
    $pyArgs += @("--out", $remoteCsv, "--out-cve", $remoteCveCsv)
}

$useSudo = [bool]$Sudo
if ($Modalita -eq "simulazione" -and -not $PSBoundParameters.ContainsKey("Sudo")) {
    $useSudo = $false
}
$runner = if ($useSudo) { "sudo python3" } else { "python3" }
$quotedRemoteDir = ConvertTo-ShSingleQuoted $remoteDir
$quotedArgs = $pyArgs | ForEach-Object { ConvertTo-ShSingleQuoted ([string]$_) }
$remoteCmd = "mkdir -p $quotedRemoteDir && $runner " + ($quotedArgs -join " ")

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
    Write-Error "Errore durante il download di $remoteDocx (exit code $LASTEXITCODE)."
    exit $LASTEXITCODE
}

$localDocx = Join-Path $localReportsDir $docxName
if (-not (Test-Path $localDocx) -or (Get-Item $localDocx).Length -le 0) {
    Write-Error "Download non verificato: file report mancante o vuoto ($localDocx)."
    exit 1
}

if ($SalvaCsv) {
    & scp.exe @sshOpts "${VmUser}@${VmIp}:$remoteCsv" "$localReportsDir\"
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Errore durante il download del CSV dispositivi ($remoteCsv, exit code $LASTEXITCODE)."
        exit $LASTEXITCODE
    }
    $localCsv = Join-Path $localReportsDir $csvName
    if (-not (Test-Path $localCsv) -or (Get-Item $localCsv).Length -le 0) {
        Write-Error "Download CSV non verificato: file mancante o vuoto ($localCsv)."
        exit 1
    }

    & scp.exe @sshOpts "${VmUser}@${VmIp}:$remoteCveCsv" "$localReportsDir\"
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "CSV CVE non scaricato ($remoteCveCsv, exit code $LASTEXITCODE). Potrebbe non essere stato generato se 0 CVE rilevate."
    }
}

Write-Host "[OK] Report pronto: $localDocx" -ForegroundColor Green

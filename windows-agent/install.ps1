<#
.SYNOPSIS
    Installer agen Learnhub Kisvoca untuk Windows Server.

.DESCRIPTION
    Mengunduh learnhub-agent.ps1 (atau memakai file agen di folder yang
    sama dengan installer ini), menulis config.json, mendaftarkan
    Scheduled Task "LearnhubKisvocaAgent" yang berjalan saat startup
    sebagai SYSTEM, memulainya, lalu menampilkan kode pairing LH-XXXX.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File install.ps1 -ServerUrl https://learnhub.smkislamkrembung.sch.id:8443

.NOTES
    Jalankan dari PowerShell sebagai Administrator.
    Kompatibel Windows PowerShell 5.1 (Windows Server 2016/2019/2022/2025).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$ServerUrl
)

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

$TaskName    = 'LearnhubKisvocaAgent'
$BaseDir     = Join-Path $env:ProgramData 'LearnhubKisvoca'
$AgentPath   = Join-Path $BaseDir 'learnhub-agent.ps1'
$ConfigPath  = Join-Path $BaseDir 'config.json'
$StatePath   = Join-Path $BaseDir 'state.json'
$DownloadUrl = 'https://raw.githubusercontent.com/pingfromsaiko/learnhub-apt/main/windows-agent/learnhub-agent.ps1'

# --- wajib Administrator ----------------------------------------------------
$identity  = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'ERROR: installer ini harus dijalankan sebagai Administrator.' -ForegroundColor Red
    Write-Host 'Tutup jendela ini, klik kanan PowerShell, pilih "Run as administrator", lalu jalankan lagi:'
    Write-Host ('  powershell.exe -NoProfile -ExecutionPolicy Bypass -File install.ps1 -ServerUrl {0}' -f $ServerUrl)
    exit 1
}

# --- validasi ServerUrl -----------------------------------------------------
$ServerUrl = $ServerUrl.Trim().TrimEnd('/')
if ($ServerUrl -notmatch '^https?://[^/\s]+(:\d+)?$') {
    Write-Host ('ERROR: -ServerUrl tidak valid: {0}' -f $ServerUrl) -ForegroundColor Red
    Write-Host 'Contoh yang benar: -ServerUrl https://learnhub.smkislamkrembung.sch.id:8443'
    exit 1
}

Write-Host 'Memasang agen Learnhub Kisvoca untuk Windows Server...'
Write-Host ('Server: {0}' -f $ServerUrl)

# --- folder + file agen -----------------------------------------------------
if (-not (Test-Path -LiteralPath $BaseDir)) {
    New-Item -ItemType Directory -Path $BaseDir -Force | Out-Null
}

$localAgent = $null
if ($PSScriptRoot) {
    $candidate = Join-Path $PSScriptRoot 'learnhub-agent.ps1'
    if (Test-Path -LiteralPath $candidate) { $localAgent = $candidate }
}

# Hentikan task lama dulu supaya file agen bisa ditimpa saat reinstall.
$existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existingTask) {
    try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction Stop } catch { }
    Start-Sleep -Seconds 2
}

if ($localAgent) {
    Write-Host ('Memakai file agen lokal: {0}' -f $localAgent)
    Copy-Item -LiteralPath $localAgent -Destination $AgentPath -Force
} else {
    Write-Host ('Mengunduh agen dari {0} ...' -f $DownloadUrl)
    try {
        Invoke-WebRequest -Uri $DownloadUrl -OutFile $AgentPath -UseBasicParsing -TimeoutSec 60
    } catch {
        Write-Host ('ERROR: gagal mengunduh agen: {0}' -f $_.Exception.Message) -ForegroundColor Red
        Write-Host 'Periksa koneksi internet VM, lalu jalankan installer ini lagi.'
        exit 1
    }
}

# --- config.json ------------------------------------------------------------
$config = [ordered]@{ serverUrl = $ServerUrl }
$config | ConvertTo-Json | Set-Content -LiteralPath $ConfigPath -Encoding UTF8
Write-Host ('Konfigurasi ditulis: {0}' -f $ConfigPath)

# Batasi folder hanya untuk SYSTEM dan Administrators (state berisi token).
try {
    & icacls.exe $BaseDir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
} catch { }

# --- Scheduled Task ---------------------------------------------------------
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $AgentPath)
$trigger = New-ScheduledTaskTrigger -AtStartup
$taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' `
    -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Seconds 0)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $taskPrincipal -Settings $settings `
    -Description 'Agen Learnhub Kisvoca (validasi lab Windows Server, read-only)' `
    -Force | Out-Null
Write-Host ('Scheduled Task "{0}" terdaftar (jalan saat startup sebagai SYSTEM).' -f $TaskName)

Start-ScheduledTask -TaskName $TaskName
Write-Host 'Agen dimulai, menunggu kode pairing...'

# --- tunggu state lalu tampilkan kode ---------------------------------------
$deadline = (Get-Date).AddSeconds(20)
while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath $StatePath)) {
    Start-Sleep -Milliseconds 500
}
Start-Sleep -Seconds 2

Write-Host ''
if (Test-Path -LiteralPath $AgentPath) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $AgentPath -ShowCode
} else {
    Write-Host 'Agen terpasang, tetapi kode pairing belum bisa ditampilkan.'
}
Write-Host ''
Write-Host 'Selesai. Masukkan kode pairing di atas di web Learnhub Kisvoca,'
Write-Host 'menu Validasi, lalu klik Hubungkan Server sampai statusnya Online.'

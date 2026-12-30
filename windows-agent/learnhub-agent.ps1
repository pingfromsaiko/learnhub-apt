<#
.SYNOPSIS
    Agen Learnhub Kisvoca untuk Windows Server (read-only).

.DESCRIPTION
    Agen menyambung KELUAR ke server Learnhub Kisvoca (long-polling),
    sama seperti agen Linux: tampilkan kode pairing LH-XXXX, siswa
    memasukkan kode itu di web, lalu validasi lab dijalankan dari web.
    Agen tidak membuka port dengar dan tidak mengubah konfigurasi siswa.

    Konfigurasi : C:\ProgramData\LearnhubKisvoca\config.json  { "serverUrl": "http://IP:8080" }
    State       : C:\ProgramData\LearnhubKisvoca\state.json

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File learnhub-agent.ps1 -ShowCode
    Menampilkan kode pairing / status terhubung.

.NOTES
    Kompatibel Windows PowerShell 5.1 (Windows Server 2016/2019/2022/2025).
#>
[CmdletBinding()]
param(
    [switch]$ShowCode
)

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

$script:AgentVersion = '1.0.0-windows'
$script:BaseDir      = Join-Path $env:ProgramData 'LearnhubKisvoca'
$script:ConfigPath   = Join-Path $script:BaseDir 'config.json'
$script:StatePath    = Join-Path $script:BaseDir 'state.json'
$script:State        = $null

function Write-Log {
    param([string]$Message)
    Write-Host ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message)
}

function Ensure-BaseDir {
    if (-not (Test-Path -LiteralPath $script:BaseDir)) {
        New-Item -ItemType Directory -Path $script:BaseDir -Force | Out-Null
    }
}

function Read-JsonFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
        return ($raw | ConvertFrom-Json -ErrorAction Stop)
    } catch {
        return $null
    }
}

function Get-ServerUrl {
    $cfg = Read-JsonFile -Path $script:ConfigPath
    if ($cfg -and $cfg.serverUrl) {
        return ([string]$cfg.serverUrl).Trim().TrimEnd('/')
    }
    return ''
}

function New-PairingCode {
    # Tanpa karakter ambigu: I, L, O, 0, 1.
    $chars = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 4
        $rng.GetBytes($bytes)
        $code = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
        return ('LH-' + $code)
    } finally {
        $rng.Dispose()
    }
}

function Save-State {
    Ensure-BaseDir
    $tmp = $script:StatePath + '.tmp'
    $json = $script:State | ConvertTo-Json -Depth 5
    Set-Content -LiteralPath $tmp -Value $json -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $script:StatePath -Force
}

function Load-State {
    Ensure-BaseDir
    $s = Read-JsonFile -Path $script:StatePath
    if (-not $s) {
        $s = [pscustomobject]@{
            pairingCode = (New-PairingCode)
            token       = ''
            serverId    = ''
            paired      = $false
            studentName = ''
        }
    }
    # Pastikan semua field ada (state lama / hasil edit manual).
    foreach ($field in @('pairingCode','token','serverId','paired','studentName')) {
        if (-not ($s.PSObject.Properties.Name -contains $field)) {
            $default = if ($field -eq 'paired') { $false } else { '' }
            $s | Add-Member -NotePropertyName $field -NotePropertyValue $default
        }
    }
    if ([string]::IsNullOrWhiteSpace([string]$s.pairingCode)) {
        $s.pairingCode = New-PairingCode
    }
    $script:State = $s
    Save-State
    return $script:State
}

function Reset-Pairing {
    # Kembali menunggu pairing dengan kode baru (unpair / token ditolak).
    $script:State.pairingCode = New-PairingCode
    $script:State.token       = ''
    $script:State.serverId    = ''
    $script:State.paired      = $false
    $script:State.studentName = ''
    Save-State
}

function Get-Hostname {
    if ($env:COMPUTERNAME) { return $env:COMPUTERNAME }
    try { return [System.Net.Dns]::GetHostName() } catch { return '' }
}

function Get-OsInfo {
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        return [pscustomobject]@{
            Caption = [string]$os.Caption
            Version = [string]$os.Version
            Build   = [string]$os.BuildNumber
        }
    } catch {
        return [pscustomobject]@{ Caption = ''; Version = ''; Build = '' }
    }
}

function Get-OsName {
    $info = Get-OsInfo
    if ($info.Caption) {
        if ($info.Version) { return ('{0} ({1})' -f $info.Caption.Trim(), $info.Version) }
        return $info.Caption.Trim()
    }
    return 'Windows'
}

function Invoke-PostJson {
    <#
        POST JSON, mengembalikan @{ Status = <int>; Data = <objek|null> }.
        Error jaringan (server tidak terjangkau) dilempar sebagai exception
        supaya pemanggil bisa backoff. HTTP error TIDAK dilempar.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)]$Body,
        [int]$TimeoutSec = 15
    )
    $json = $Body | ConvertTo-Json -Depth 10 -Compress
    try {
        $resp = Invoke-WebRequest -Uri $Url -Method Post -Body $json `
            -ContentType 'application/json; charset=utf-8' `
            -TimeoutSec $TimeoutSec -UseBasicParsing -ErrorAction Stop
        $data = $null
        if ($resp.Content) {
            try { $data = $resp.Content | ConvertFrom-Json } catch { $data = $null }
        }
        return [pscustomobject]@{ Status = [int]$resp.StatusCode; Data = $data }
    } catch [System.Net.WebException] {
        $response = $_.Exception.Response
        if (-not $response) { throw }
        $status = [int]$response.StatusCode
        $text = ''
        try {
            $reader = New-Object System.IO.StreamReader($response.GetResponseStream())
            $text = $reader.ReadToEnd()
            $reader.Close()
        } catch { }
        $data = $null
        if ($text) {
            try { $data = $text | ConvertFrom-Json } catch { $data = $null }
        }
        return [pscustomobject]@{ Status = $status; Data = $data }
    }
}

# ---------------------------------------------------------------------------
# Helper cek (semua read-only, tahan error: gagal = nilai 0 + detail)
# ---------------------------------------------------------------------------

function New-Check {
    param([string]$Id, [string]$Label, [bool]$Ok, [string]$Detail)
    return [ordered]@{
        id     = $Id
        label  = $Label
        value  = $(if ($Ok) { 1 } else { 0 })
        detail = $Detail
    }
}

function Invoke-Check {
    # Menjalankan scriptblock cek yang mengembalikan @{ Ok=..; Detail=.. }.
    param([string]$Id, [string]$Label, [scriptblock]$Body)
    try {
        $r = & $Body
        return (New-Check -Id $Id -Label $Label -Ok ([bool]$r.Ok) -Detail ([string]$r.Detail))
    } catch {
        return (New-Check -Id $Id -Label $Label -Ok $false -Detail ('Gagal dicek: ' + $_.Exception.Message))
    }
}

function Test-ServiceRunning {
    param([string]$Name)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        return @{ Ok = $false; Detail = ('Service {0} tidak ditemukan' -f $Name) }
    }
    return @{
        Ok     = ($svc.Status -eq 'Running')
        Detail = ('Service {0}: {1}' -f $Name, $svc.Status)
    }
}

function Test-PortListen {
    param([int]$Port, [string]$Protocol = 'TCP')
    if ($Protocol -eq 'UDP') {
        $eps = @(Get-NetUDPEndpoint -LocalPort $Port -ErrorAction SilentlyContinue)
        if ($eps.Count -gt 0) {
            return @{ Ok = $true; Detail = ('Port UDP {0} listen di {1}' -f $Port, $eps[0].LocalAddress) }
        }
        return @{ Ok = $false; Detail = ('Port UDP {0} tidak listen' -f $Port) }
    }
    $conns = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
    if ($conns.Count -gt 0) {
        return @{ Ok = $true; Detail = ('Port TCP {0} listen di {1}' -f $Port, $conns[0].LocalAddress) }
    }
    return @{ Ok = $false; Detail = ('Port TCP {0} tidak listen' -f $Port) }
}

function Test-WindowsFeatureInstalled {
    param([string]$Name, [string]$DisplayName)
    # Cara utama: Get-WindowsFeature (modul ServerManager, bawaan Windows Server).
    try {
        if (-not (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
            Import-Module ServerManager -ErrorAction Stop
        }
        $feature = Get-WindowsFeature -Name $Name -ErrorAction Stop
        if ($feature) {
            return @{
                Ok     = [bool]$feature.Installed
                Detail = ('Role/fitur {0}: {1}' -f $DisplayName, $(if ($feature.Installed) { 'terinstall' } else { 'belum terinstall' }))
            }
        }
    } catch { }
    # Fallback: fitur opsional Windows.
    try {
        $opt = Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop
        if ($opt) {
            return @{
                Ok     = ($opt.State -eq 'Enabled')
                Detail = ('Fitur {0}: {1}' -f $DisplayName, $opt.State)
            }
        }
    } catch { }
    return @{ Ok = $false; Detail = ('Role/fitur {0} tidak terdeteksi terinstall' -f $DisplayName) }
}

function Get-ActiveIPv4 {
    $addrs = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.IPAddress -and
            $_.IPAddress -notlike '169.254.*' -and
            $_.IPAddress -ne '127.0.0.1' -and
            $_.AddressState -eq 'Preferred'
        })
    return $addrs
}

# ---------------------------------------------------------------------------
# Lab Windows Server (masing-masing tepat 5 cek biner)
# ---------------------------------------------------------------------------

function Get-LabWinCekAgen {
    $os = Get-OsInfo
    return @(
        (Invoke-Check 'hostname' 'Hostname terisi' {
            $h = Get-Hostname
            @{ Ok = [bool]$h; Detail = $(if ($h) { 'Hostname: ' + $h } else { 'Hostname kosong' }) }
        }),
        (Invoke-Check 'os-windows-server' 'OS Windows Server terdeteksi' {
            @{ Ok = ($os.Caption -match 'Windows Server')
               Detail = $(if ($os.Caption) { $os.Caption.Trim() } else { 'OS tidak terbaca' }) }
        }),
        (Invoke-Check 'versi-os' 'Versi OS terbaca' {
            $v = $os.Version
            @{ Ok = [bool]$v
               Detail = $(if ($v) { 'Versi {0} build {1}' -f $v, $os.Build } else { 'Versi OS tidak terbaca' }) }
        }),
        (Invoke-Check 'user' 'User saat ini terbaca' {
            $u = [System.Environment]::UserName
            @{ Ok = [bool]$u; Detail = $(if ($u) { 'User: ' + $u } else { 'User tidak terbaca' }) }
        }),
        (Invoke-Check 'timezone' 'Timezone terisi' {
            $tz = (Get-TimeZone -ErrorAction Stop).Id
            @{ Ok = [bool]$tz; Detail = $(if ($tz) { 'Timezone: ' + $tz } else { 'Timezone kosong' }) }
        })
    )
}

function Get-LabWinHostnameIp {
    return @(
        (Invoke-Check 'hostname' 'Hostname terisi' {
            $h = Get-Hostname
            @{ Ok = [bool]$h; Detail = $(if ($h) { 'Hostname: ' + $h } else { 'Hostname kosong' }) }
        }),
        (Invoke-Check 'ipv4-aktif' 'Ada IPv4 aktif' {
            $addrs = Get-ActiveIPv4
            if ($addrs.Count -gt 0) {
                @{ Ok = $true; Detail = ('IPv4: {0} ({1})' -f $addrs[0].IPAddress, $addrs[0].InterfaceAlias) }
            } else {
                @{ Ok = $false; Detail = 'Tidak ada IPv4 aktif' }
            }
        }),
        (Invoke-Check 'ip-statis' 'IP mode statis (DHCP nonaktif)' {
            $addrs = Get-ActiveIPv4
            if ($addrs.Count -eq 0) {
                return @{ Ok = $false; Detail = 'Tidak ada interface IPv4 aktif' }
            }
            $indexes = @($addrs | ForEach-Object { $_.InterfaceIndex } | Select-Object -Unique)
            $ifaces = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $indexes -contains $_.InterfaceIndex })
            $static = @($ifaces | Where-Object { $_.Dhcp -eq 'Disabled' })
            if ($static.Count -gt 0) {
                @{ Ok = $true; Detail = ('DHCP nonaktif di {0}' -f $static[0].InterfaceAlias) }
            } else {
                @{ Ok = $false; Detail = 'Interface aktif masih memakai DHCP' }
            }
        }),
        (Invoke-Check 'gateway' 'Default gateway terisi' {
            $cfgs = @(Get-NetIPConfiguration -ErrorAction Stop)
            $gw = $null
            foreach ($c in $cfgs) {
                if ($c.IPv4DefaultGateway -and $c.IPv4DefaultGateway.NextHop) {
                    $gw = $c.IPv4DefaultGateway.NextHop; break
                }
            }
            @{ Ok = [bool]$gw; Detail = $(if ($gw) { 'Gateway: ' + $gw } else { 'Default gateway kosong' }) }
        }),
        (Invoke-Check 'dns' 'DNS server terisi' {
            $cfgs = @(Get-NetIPConfiguration -ErrorAction Stop)
            $dns = @()
            foreach ($c in $cfgs) {
                if ($c.DNSServer -and $c.DNSServer.ServerAddresses) {
                    $dns += @($c.DNSServer.ServerAddresses)
                }
            }
            $dns = @($dns | Where-Object { $_ } | Select-Object -Unique)
            if ($dns.Count -gt 0) {
                @{ Ok = $true; Detail = ('DNS: ' + ($dns -join ', ')) }
            } else {
                @{ Ok = $false; Detail = 'DNS server kosong' }
            }
        })
    )
}

function Get-LabWinAddsDns {
    return @(
        (Invoke-Check 'role-adds' 'Role AD DS terinstall' {
            Test-WindowsFeatureInstalled -Name 'AD-Domain-Services' -DisplayName 'AD DS'
        }),
        (Invoke-Check 'service-ntds' 'Service NTDS berjalan' {
            Test-ServiceRunning -Name 'NTDS'
        }),
        (Invoke-Check 'service-dns' 'Service DNS berjalan' {
            Test-ServiceRunning -Name 'DNS'
        }),
        (Invoke-Check 'domain' 'Komputer tergabung domain' {
            $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
            if ($cs.PartOfDomain -and $cs.Domain -and $cs.Domain -ne 'WORKGROUP') {
                @{ Ok = $true; Detail = ('Domain: ' + $cs.Domain) }
            } else {
                @{ Ok = $false; Detail = ('Masih workgroup: ' + $cs.Workgroup) }
            }
        }),
        (Invoke-Check 'port-53' 'Port 53 listen' {
            $tcp = Test-PortListen -Port 53 -Protocol 'TCP'
            if ($tcp.Ok) { return $tcp }
            return (Test-PortListen -Port 53 -Protocol 'UDP')
        })
    )
}

function Get-LabWinDhcp {
    $getScopes = {
        if (-not (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue)) {
            Import-Module DhcpServer -ErrorAction Stop
        }
        return @(Get-DhcpServerv4Scope -ErrorAction Stop)
    }
    return @(
        (Invoke-Check 'role-dhcp' 'Role DHCP Server terinstall' {
            Test-WindowsFeatureInstalled -Name 'DHCP' -DisplayName 'DHCP Server'
        }),
        (Invoke-Check 'service-dhcp' 'Service DHCPServer berjalan' {
            Test-ServiceRunning -Name 'DHCPServer'
        }),
        (Invoke-Check 'scope-ada' 'Ada DHCP scope IPv4' {
            $scopes = & $getScopes
            if ($scopes.Count -gt 0) {
                @{ Ok = $true; Detail = ('Scope: {0} ({1})' -f $scopes[0].Name, $scopes[0].ScopeId) }
            } else {
                @{ Ok = $false; Detail = 'Belum ada DHCP scope IPv4' }
            }
        }),
        (Invoke-Check 'scope-aktif' 'Ada scope berstatus Active' {
            $scopes = & $getScopes
            $active = @($scopes | Where-Object { [string]$_.State -eq 'Active' })
            if ($active.Count -gt 0) {
                @{ Ok = $true; Detail = ('Scope aktif: {0} ({1})' -f $active[0].Name, $active[0].ScopeId) }
            } else {
                @{ Ok = $false; Detail = 'Tidak ada scope berstatus Active' }
            }
        }),
        (Invoke-Check 'port-67' 'Port UDP 67 listen' {
            Test-PortListen -Port 67 -Protocol 'UDP'
        })
    )
}

function Get-IisWebsites {
    # Mengembalikan daftar nama website, atau $null bila tidak bisa dicek.
    try {
        if (-not (Get-Command Get-Website -ErrorAction SilentlyContinue)) {
            Import-Module WebAdministration -ErrorAction Stop
        }
        $sites = @(Get-Website -ErrorAction Stop)
        return @($sites | ForEach-Object { [string]$_.Name })
    } catch { }
    # Fallback: appcmd bawaan IIS.
    try {
        $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
        if (Test-Path -LiteralPath $appcmd) {
            $out = @(& $appcmd list site 2>$null)
            $names = @()
            foreach ($line in $out) {
                if ($line -match '^SITE\s+"([^"]+)"') { $names += $Matches[1] }
            }
            return $names
        }
    } catch { }
    return $null
}

function Get-LabWinIis {
    return @(
        (Invoke-Check 'role-iis' 'Role Web Server (IIS) terinstall' {
            Test-WindowsFeatureInstalled -Name 'Web-Server' -DisplayName 'Web Server (IIS)'
        }),
        (Invoke-Check 'service-w3svc' 'Service W3SVC berjalan' {
            Test-ServiceRunning -Name 'W3SVC'
        }),
        (Invoke-Check 'website-ada' 'Ada website IIS' {
            $sites = Get-IisWebsites
            if ($null -eq $sites) {
                return @{ Ok = $false; Detail = 'Daftar website IIS tidak bisa dibaca' }
            }
            if ($sites.Count -gt 0) {
                @{ Ok = $true; Detail = ('Website: ' + ($sites -join ', ')) }
            } else {
                @{ Ok = $false; Detail = 'Belum ada website IIS' }
            }
        }),
        (Invoke-Check 'port-80' 'Port 80 listen' {
            Test-PortListen -Port 80 -Protocol 'TCP'
        }),
        (Invoke-Check 'http-localhost' 'http://localhost merespons sukses' {
            try {
                $resp = Invoke-WebRequest -Uri 'http://localhost/' -TimeoutSec 5 `
                    -UseBasicParsing -ErrorAction Stop
                $code = [int]$resp.StatusCode
                @{ Ok = ($code -ge 200 -and $code -lt 400)
                   Detail = ('HTTP {0} dari http://localhost/' -f $code) }
            } catch [System.Net.WebException] {
                if ($_.Exception.Response) {
                    $code = [int]$_.Exception.Response.StatusCode
                    return @{ Ok = ($code -ge 200 -and $code -lt 400)
                              Detail = ('HTTP {0} dari http://localhost/' -f $code) }
                }
                throw
            }
        })
    )
}

function Get-LabWinUserGrup {
    $builtinUsers  = @('Administrator','Guest','DefaultAccount','WDAGUtilityAccount','krbtgt')
    $builtinGroups = @('Administrators','Users','Guests','Power Users','Remote Desktop Users',
        'Backup Operators','Replicator','Network Configuration Operators',
        'Performance Monitor Users','Performance Log Users','Distributed COM Users',
        'IIS_IUSRS','Cryptographic Operators','Event Log Readers',
        'Certificate Service DCOM Access','RDS Remote Access Servers',
        'RDS Endpoint Servers','RDS Management Servers','Hyper-V Administrators',
        'Access Control Assistance Operators','Remote Management Users',
        'System Managed Accounts Group','Storage Replica Administrators')
    return @(
        (Invoke-Check 'user-lokal' 'Ada user lokal non-bawaan yang aktif' {
            $users = @(Get-LocalUser -ErrorAction Stop |
                Where-Object { $builtinUsers -notcontains $_.Name -and $_.Enabled })
            if ($users.Count -gt 0) {
                @{ Ok = $true; Detail = ('User lokal aktif: ' + $users[0].Name) }
            } else {
                @{ Ok = $false; Detail = 'Belum ada user lokal non-bawaan yang aktif' }
            }
        }),
        (Invoke-Check 'grup-administrators' 'Grup Administrators ada' {
            $g = Get-LocalGroup -Name 'Administrators' -ErrorAction SilentlyContinue
            @{ Ok = [bool]$g
               Detail = $(if ($g) { 'Grup Administrators ditemukan' } else { 'Grup Administrators tidak ditemukan' }) }
        }),
        (Invoke-Check 'anggota-administrators' 'Ada anggota grup Administrators' {
            $members = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop)
            if ($members.Count -gt 0) {
                @{ Ok = $true; Detail = ('Anggota: ' + (($members | ForEach-Object { $_.Name }) -join ', ')) }
            } else {
                @{ Ok = $false; Detail = 'Grup Administrators kosong' }
            }
        }),
        (Invoke-Check 'grup-lokal' 'Ada grup lokal non-bawaan' {
            $groups = @(Get-LocalGroup -ErrorAction Stop |
                Where-Object { $builtinGroups -notcontains $_.Name })
            if ($groups.Count -gt 0) {
                @{ Ok = $true; Detail = ('Grup lokal: ' + $groups[0].Name) }
            } else {
                @{ Ok = $false; Detail = 'Belum ada grup lokal non-bawaan' }
            }
        }),
        (Invoke-Check 'kebijakan-password' 'Kebijakan password minimum aktif' {
            # net accounts tanpa argumen = hanya membaca kebijakan.
            $out = @(& net.exe accounts 2>$null)
            $minLen = $null
            foreach ($line in $out) {
                if ($line -match 'Minimum password length\s*:\s*(\d+)') {
                    $minLen = [int]$Matches[1]; break
                }
            }
            if ($null -ne $minLen) {
                @{ Ok = ($minLen -gt 0)
                   Detail = ('Panjang password minimum: {0} karakter' -f $minLen) }
            } else {
                @{ Ok = $false; Detail = 'Kebijakan password minimum tidak terbaca' }
            }
        })
    )
}

function Get-CustomSmbShares {
    $shares = @(Get-SmbShare -ErrorAction Stop |
        Where-Object { $_.Name -notlike '*$' })
    return $shares
}

function Get-LabWinFileSharing {
    return @(
        (Invoke-Check 'service-server' 'Service Server (LanmanServer) berjalan' {
            Test-ServiceRunning -Name 'LanmanServer'
        }),
        (Invoke-Check 'share-ada' 'Ada SMB share non-bawaan' {
            $shares = Get-CustomSmbShares
            if ($shares.Count -gt 0) {
                @{ Ok = $true; Detail = ('Share: {0} -> {1}' -f $shares[0].Name, $shares[0].Path) }
            } else {
                @{ Ok = $false; Detail = 'Belum ada SMB share non-bawaan' }
            }
        }),
        (Invoke-Check 'folder-share' 'Folder share ada' {
            $shares = Get-CustomSmbShares
            if ($shares.Count -eq 0) {
                return @{ Ok = $false; Detail = 'Belum ada SMB share non-bawaan' }
            }
            $existing = @($shares | Where-Object { $_.Path -and (Test-Path -LiteralPath $_.Path) })
            if ($existing.Count -gt 0) {
                @{ Ok = $true; Detail = ('Folder ada: ' + $existing[0].Path) }
            } else {
                @{ Ok = $false; Detail = ('Folder share tidak ditemukan: ' + $shares[0].Path) }
            }
        }),
        (Invoke-Check 'permission-share' 'Share punya permission' {
            $shares = Get-CustomSmbShares
            if ($shares.Count -eq 0) {
                return @{ Ok = $false; Detail = 'Belum ada SMB share non-bawaan' }
            }
            foreach ($share in $shares) {
                $access = @(Get-SmbShareAccess -Name $share.Name -ErrorAction SilentlyContinue)
                if ($access.Count -gt 0) {
                    $who = ($access | ForEach-Object {
                        '{0} ({1})' -f $_.AccountName, $_.AccessRight
                    }) -join ', '
                    return @{ Ok = $true; Detail = ('Permission {0}: {1}' -f $share.Name, $who) }
                }
            }
            return @{ Ok = $false; Detail = 'Share belum punya permission' }
        }),
        (Invoke-Check 'smbv1-nonaktif' 'SMBv1 nonaktif' {
            try {
                $cfg = Get-SmbServerConfiguration -ErrorAction Stop
                return @{ Ok = (-not [bool]$cfg.EnableSMB1Protocol)
                          Detail = $(if ($cfg.EnableSMB1Protocol) { 'SMBv1 masih aktif' } else { 'SMBv1 nonaktif' }) }
            } catch { }
            try {
                $opt = Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol' -ErrorAction Stop
                return @{ Ok = ($opt.State -eq 'Disabled')
                          Detail = ('Fitur SMB1Protocol: {0}' -f $opt.State) }
            } catch { }
            $reg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' `
                -Name 'SMB1' -ErrorAction SilentlyContinue
            if ($reg -and $null -ne $reg.SMB1) {
                return @{ Ok = ([int]$reg.SMB1 -eq 0)
                          Detail = ('Registry SMB1 = {0}' -f $reg.SMB1) }
            }
            return @{ Ok = $false; Detail = 'Status SMBv1 tidak terbaca' }
        })
    )
}

function Get-LabWinRdpFirewall {
    return @(
        (Invoke-Check 'rdp-aktif' 'Remote Desktop diaktifkan' {
            $reg = Get-ItemProperty `
                -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' `
                -Name 'fDenyTSConnections' -ErrorAction Stop
            $value = [int]$reg.fDenyTSConnections
            @{ Ok = ($value -eq 0)
               Detail = $(if ($value -eq 0) { 'fDenyTSConnections = 0 (RDP aktif)' }
                          else { 'fDenyTSConnections = 1 (RDP nonaktif)' }) }
        }),
        (Invoke-Check 'service-termservice' 'Service TermService berjalan' {
            Test-ServiceRunning -Name 'TermService'
        }),
        (Invoke-Check 'firewall-aktif' 'Firewall profile aktif' {
            $profiles = @(Get-NetFirewallProfile -ErrorAction Stop |
                Where-Object { $_.Enabled -eq $true -or [string]$_.Enabled -eq 'True' })
            if ($profiles.Count -gt 0) {
                @{ Ok = $true; Detail = ('Profile aktif: ' + (($profiles | ForEach-Object { $_.Name }) -join ', ')) }
            } else {
                @{ Ok = $false; Detail = 'Tidak ada firewall profile yang aktif' }
            }
        }),
        (Invoke-Check 'rule-rdp' 'Rule firewall Remote Desktop aktif' {
            $rules = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object {
                ($_.DisplayGroup -eq 'Remote Desktop' -or $_.Name -like 'RemoteDesktop*') -and
                ($_.Enabled -eq $true -or [string]$_.Enabled -eq 'True')
            })
            if ($rules.Count -gt 0) {
                @{ Ok = $true; Detail = ('Rule aktif: ' + $rules[0].DisplayName) }
            } else {
                @{ Ok = $false; Detail = 'Rule firewall Remote Desktop belum aktif' }
            }
        }),
        (Invoke-Check 'port-3389' 'Port 3389 listen' {
            Test-PortListen -Port 3389 -Protocol 'TCP'
        })
    )
}

function Invoke-LabChecks {
    param([string]$LabId)
    $checks = $null
    switch ($LabId) {
        'win-cek-agen'     { $checks = Get-LabWinCekAgen }
        'win-hostname-ip'  { $checks = Get-LabWinHostnameIp }
        'win-adds-dns'     { $checks = Get-LabWinAddsDns }
        'win-dhcp'         { $checks = Get-LabWinDhcp }
        'win-iis'          { $checks = Get-LabWinIis }
        'win-user-grup'    { $checks = Get-LabWinUserGrup }
        'win-file-sharing' { $checks = Get-LabWinFileSharing }
        'win-rdp-firewall' { $checks = Get-LabWinRdpFirewall }
        default            { return $null }
    }
    $checks = @($checks)
    $binary = -join ($checks | ForEach-Object { [string]$_.value })
    return [ordered]@{
        ok       = $true
        lab      = $LabId
        binary   = $binary
        checks   = $checks
        hostname = (Get-Hostname)
        os       = (Get-OsName)
        paired   = $true
    }
}

# ---------------------------------------------------------------------------
# Mode tampil kode + loop utama (register -> poll -> result)
# ---------------------------------------------------------------------------

function Show-PairingStatus {
    $state = Load-State
    $serverUrl = Get-ServerUrl
    Write-Host 'Learnhub Kisvoca - Agen Windows Server'
    Write-Host ('Hostname : {0}' -f (Get-Hostname))
    Write-Host ('Server   : {0}' -f $(if ($serverUrl) { $serverUrl } else { '(belum diatur di config.json)' }))
    if ($state.paired -and $state.token) {
        Write-Host ('Status   : Terhubung atas nama {0}' -f $(if ($state.studentName) { $state.studentName } else { '-' }))
    } else {
        Write-Host ('Kode pairing: {0}' -f $state.pairingCode)
        Write-Host 'Masukkan kode ini di web Learnhub Kisvoca, menu Validasi, lalu klik Hubungkan Server.'
    }
}

function Start-AgentLoop {
    $state = Load-State
    $backoff = 2
    Write-Log ('Agen Learnhub Kisvoca (Windows) menyambung keluar. Kode pairing: {0}' -f $state.pairingCode)
    Write-Log 'Tidak ada port dengar yang dibuka (read-only).'

    while ($true) {
        try {
            $serverUrl = Get-ServerUrl
            if (-not $serverUrl) {
                Write-Log ('serverUrl belum diatur di {0}; menunggu 10 detik...' -f $script:ConfigPath)
                Start-Sleep -Seconds 10
                continue
            }

            if (-not ($script:State.paired -and $script:State.serverId -and $script:State.token)) {
                $resp = Invoke-PostJson -Url ($serverUrl + '/agent/register') -TimeoutSec 15 -Body @{
                    code         = [string]$script:State.pairingCode
                    hostname     = (Get-Hostname)
                    os           = (Get-OsName)
                    agentVersion = $script:AgentVersion
                }
                $backoff = 2
                if ($resp.Data -and $resp.Data.paired) {
                    $script:State.serverId    = [string]$resp.Data.serverId
                    $script:State.token       = [string]$resp.Data.token
                    $script:State.studentName = [string]$resp.Data.studentName
                    $script:State.paired      = $true
                    Save-State
                    Write-Log ('Terhubung ke Learnhub Kisvoca atas nama {0}' -f `
                        $(if ($script:State.studentName) { $script:State.studentName } else { '-' }))
                } else {
                    Start-Sleep -Seconds 3
                }
                continue
            }

            $resp = Invoke-PostJson -Url ($serverUrl + '/agent/poll') -TimeoutSec 40 -Body @{
                serverId     = [string]$script:State.serverId
                token        = [string]$script:State.token
                hostname     = (Get-Hostname)
                os           = (Get-OsName)
                agentVersion = $script:AgentVersion
            }

            if ($resp.Status -eq 401) {
                Write-Log 'Token ditolak server; kembali menunggu pairing dengan kode baru.'
                Reset-Pairing
                Write-Log ('Kode pairing baru: {0}' -f $script:State.pairingCode)
                continue
            }
            if ($resp.Status -ge 400) {
                throw ('Server membalas HTTP {0} saat poll' -f $resp.Status)
            }
            $backoff = 2

            $data = $resp.Data
            if (-not $data) { continue }

            if ($data.type -eq 'validate') {
                $labId = [string]$data.labId
                Write-Log ('Perintah validasi diterima: {0}' -f $labId)
                $result = Invoke-LabChecks -LabId $labId
                if ($null -eq $result) {
                    $result = [ordered]@{ ok = $false; error = 'lab tidak dikenal' }
                }
                $send = Invoke-PostJson -Url ($serverUrl + '/agent/result') -TimeoutSec 15 -Body @{
                    serverId  = [string]$script:State.serverId
                    token     = [string]$script:State.token
                    requestId = [string]$data.requestId
                    result    = $result
                }
                if ($send.Status -eq 401) {
                    Write-Log 'Token ditolak server saat kirim hasil; kembali menunggu pairing.'
                    Reset-Pairing
                    Write-Log ('Kode pairing baru: {0}' -f $script:State.pairingCode)
                } elseif ($result.ok) {
                    Write-Log ('Hasil {0}: {1}' -f $labId, $result.binary)
                }
            } elseif ($data.type -eq 'unpair') {
                Write-Log 'Diputus dari web Learnhub Kisvoca; kode pairing baru dibuat.'
                Reset-Pairing
                Write-Log ('Kode pairing baru: {0}' -f $script:State.pairingCode)
            }
            # type lain / kosong = tidak ada perintah, poll lagi.
        } catch {
            Write-Log ('Server tidak terjangkau ({0}), coba lagi {1} detik' -f $_.Exception.Message, $backoff)
            Start-Sleep -Seconds $backoff
            $backoff = [Math]::Min($backoff * 2, 30)
        }
    }
}

if ($ShowCode) {
    Show-PairingStatus
    return
}

# Satu instance saja (Scheduled Task + jalan manual tidak boleh dobel).
$mutex = New-Object System.Threading.Mutex($false, 'Global\LearnhubKisvocaAgent')
$acquired = $false
try {
    $acquired = $mutex.WaitOne(0)
} catch [System.Threading.AbandonedMutexException] {
    $acquired = $true
}
if (-not $acquired) {
    Write-Log 'Agen Learnhub Kisvoca sudah berjalan; instance ini berhenti.'
    return
}
try {
    Start-AgentLoop
} finally {
    try { $mutex.ReleaseMutex() } catch { }
    $mutex.Dispose()
}

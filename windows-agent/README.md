# Agen Learnhub Kisvoca — Windows Server

Agen ini membuat VM Windows Server siswa bisa divalidasi dari web
Learnhub Kisvoca, sama seperti agen Linux: agen menampilkan kode
pairing `LH-XXXX`, siswa memasukkan kode itu di web, lalu validasi
lab dijalankan dari web dengan hasil biner **1 = benar, 0 = salah**.

Agen bersifat **read-only**: tidak mengubah konfigurasi siswa dan
tidak membuka port dengar. Agen hanya menyambung keluar ke server
Learnhub Kisvoca di jaringan lab.

Lab Windows Server yang dicek: Cek Agen, Hostname + IP Statis,
AD DS + DNS, DHCP Server, IIS, User & Grup, File Sharing, dan
Remote Desktop + Firewall.

## Cara install (siswa)

1. Buka **PowerShell sebagai Administrator** di VM Windows Server
   (klik kanan PowerShell → *Run as administrator*).
2. Unduh installer:

   ```powershell
   cd $env:TEMP
   Invoke-WebRequest https://raw.githubusercontent.com/pingfromsaiko/learnhub-apt/main/windows-agent/install.ps1 -OutFile install.ps1
   ```

3. Jalankan installer. Alamat server memakai alamat publik Learnhub Kisvoca
   Learnhub Kisvoca yang diberikan guru:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -ServerUrl https://learnhub.smkislamkrembung.sch.id:8443
   ```

4. Installer menampilkan **kode pairing `LH-XXXX`**. Masukkan kode
   itu di web Learnhub Kisvoca → menu **Validasi** → klik
   **Hubungkan Server**, sampai status server **Online**.
5. Pilih lab Windows Server, lalu klik **Validasi Sekarang**.

Install cukup sekali per VM. Agen berjalan otomatis setiap VM
menyala (Scheduled Task `LearnhubKisvocaAgent` sebagai SYSTEM).

## Lihat kode pairing lagi

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\LearnhubKisvoca\learnhub-agent.ps1 -ShowCode
```

Kalau sudah terhubung, yang tampil adalah status terhubung atas
nama siswa, bukan kode lagi.

## Cek status agen

```powershell
Get-ScheduledTask -TaskName LearnhubKisvocaAgent
Get-ScheduledTaskInfo -TaskName LearnhubKisvocaAgent
```

Status task harus `Running`. Kalau `Ready`, mulai manual:

```powershell
Start-ScheduledTask -TaskName LearnhubKisvocaAgent
```

File agen ada di `C:\ProgramData\LearnhubKisvoca\`
(`learnhub-agent.ps1`, `config.json`, `state.json`).

## Uninstall

Jalankan di PowerShell sebagai Administrator:

```powershell
Stop-ScheduledTask -TaskName LearnhubKisvocaAgent
Unregister-ScheduledTask -TaskName LearnhubKisvocaAgent -Confirm:$false
Remove-Item C:\ProgramData\LearnhubKisvoca -Recurse -Force
```

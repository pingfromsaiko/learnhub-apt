# learnhub-agent — paket .deb + repo APT LearnHub

Agen validasi konfigurasi untuk VM Debian siswa. Guru memasang paket ini
**sekali di template VM**; siswa tinggal clone template, menyalakan VM, membaca
kode pairing `LH-XXXX` yang tampil di console VM, lalu memasukkan kode itu ke
web LearnHub (halaman Validasi → Hubungkan Server). Tanpa SSH, tanpa
copy-paste perintah panjang — console Proxmox pun cukup karena siswa hanya
membaca kode pendek.

## Isi paket

- `learnhub-agent` (service systemd) — jalan otomatis tiap VM nyala,
  read-only terhadap konfigurasi yang dicek, mendengarkan port 8765.
- Kode pairing dibuat agen sendiri dan ditampilkan di console VM
  (banner sebelum login, banner sesudah login, dan perintah
  `learnhub-agent-code`). Kode berganti setiap kali berhasil dipakai
  pairing, dan clone template yang belum pairing selalu mendapat kode baru.
- Endpoint agen: `POST /pair {code}` (kode benar → token, kode salah → 403,
  percobaan dibatasi), `GET /health` dan `POST /check` (keduanya wajib
  token; hasil biner 1 = benar / 0 = salah). Kode pairing tidak pernah
  diekspos lewat HTTP — hanya tampil di console VM.

> Jangan expose port 8765 ke internet publik. Cukup LAN/Tailscale.

## Cara guru: siapkan template VM (sekali)

1. Repo APT ini sudah di-host di GitHub Pages:
   `https://pingfromsaiko.github.io/learnhub-apt/`
   Isinya `dists/`, `pool/`, dan kunci publik
   `learnhub-archive-keyring.gpg`.
2. Di VM yang akan jadi template, pasang kunci + sumber repo, lalu agennya:

   ```bash
   install -m 644 learnhub-archive-keyring.gpg /usr/share/keyrings/
   echo 'deb [signed-by=/usr/share/keyrings/learnhub-archive-keyring.gpg] https://pingfromsaiko.github.io/learnhub-apt stable main' \
     > /etc/apt/sources.list.d/learnhub.list
   apt update
   apt install learnhub-agent
   ```

3. Jadikan VM itu template di Proxmox. Selesai — update agen berikutnya
   cukup terbitkan versi baru ke repo; VM siswa ikut lewat `apt upgrade`.

## Cara siswa

1. Clone template VM dari guru, nyalakan.
2. Baca kode `LH-XXXX` di layar console VM.
3. Login LearnHub, buka halaman **Validasi**, masukkan kode itu di kolom
   **Kode pairing dari console VM**, klik **Hubungkan Server**.
4. Server muncul **Online** atas namamu. Kerjakan lab, klik
   **Validasi Sekarang**.

VM bukan dari template tapi repo LearnHub sudah disiapkan guru? Cukup ketik
pendek di console:

```bash
apt install learnhub-agent
```

Sesudah terpasang agen jalan sendiri dan kode pairing muncul di console.

## Pasang .deb langsung (tanpa repo)

```bash
apt install ./learnhub-agent_1.0.1_all.deb
```

## Membangun ulang paket + repo

Dari folder artifact ini:

```bash
sh packaging/build-deb.sh          # -> packaging/dist/learnhub-agent_1.0.1_all.deb
LEARNHUB_GPG_KEY=<key-id> sh packaging/build-repo.sh   # -> packaging/apt-repo/
```

`agent.py` di dalam paket dihasilkan dari definisi lab yang sama dengan web
(`server/src/labkit.ts`) lewat `packaging/generate-agent.ts`, jadi cek biner
agen dan web selalu konsisten. Kunci privat penandatangan repo **jangan**
ikut di-host; simpan sendiri, yang di-host hanya
`learnhub-archive-keyring.gpg` (kunci publik).

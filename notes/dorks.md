# CWP2SHELL — FOFA / Shodan / ZoomEye dork reference

Fingerprint sumber (jangan improvisasi): nuclei template resmi `cwp-webpanel`
(author `ffffffff0x`, ada di projectdiscovery & runZeroInc):

```
matcher body : "Login | CentOS WebPanel" | "CWP |用户" | "http://centos-webpanel.com" | "CentOS WebPanel"
matcher head : "cwpsrv"
fofa-query   : title=="CWP |用户" || title=="Login | CentOS WebPanel" || body="CentOS WebPanel"
```

ZoomEye query yang dipakai VulnCheck di blog: `app="CentOS WebPanel" && port="2083"`.

---

## 1. FOFA — query utama (urutan prioritas)

### Tier 1 — paling presisi, langsung dari template resmi
```
title=="Login | CentOS WebPanel"
title=="CWP |用户"
body="CentOS WebPanel"
header="cwpsrv" && port="2083"
```

### Tier 2 — gabungan untuk menutup variasi login page
```
(header="cwpsrv" || body="CentOS WebPanel" || title=="Login | CentOS WebPanel") && port="2083"
```

### Tier 3 — admin & webmail (sering ikut terekspos, target sekunder)
```
header="cwpsrv" && port="2087"
header="cwpsrv" && port="2031"
header="cwpsrv" && (port="2095" || port="2096")
```

### Tier 4 — awas false positive
```
port="2083" && (title="Login" || title="CWP")
port="2083" && body="cwp"
```
`port="2083"` saja **tidak cukup**: 2083 juga dipakai layanan lain (mis. panel custom,
beberapa CDN/proxy). Selalu kombinasikan dengan `header="cwpsrv"` atau `body="CentOS WebPanel"`.

### Filter tambahan yang berguna
```
header="cwpsrv" && port="2083" && country!="CN"          # kurangi honeypot/parked massal
header="cwpsrv" && port="2083" && after="2026-09-01"     # aset yang baru terindeks
header="cwpsrv" && port="2083" && cert!=""               # hanya yang punya TLS (CWP pakai HTTPS di 2083)
header="cwpsrv" && port="2083" && protocol=="https"
```

## 2. Shodan

```
"CWP" port:2083
cwpsrv port:2083
http.title:"Login | CentOS WebPanel"
http.html:"CentOS WebPanel" port:2083
ssl.cert.subject.cn:"*" http.title:"CWP"
```
Catatan VulnCheck: Shodan dengan banner `cwpsrv` yang ketat ≈ **23.000** host; ZoomEye
`app="CentOS WebPanel"` pada 2083 ≈ **210.000**. Selisihnya soal cara scan/counting —
anggap keduanya orde besaran, bukan sensus.

## 3. ZoomEye

```
app="CentOS WebPanel" && port="2083"
app="CentOS WebPanel"
app="CentOS WebPanel" && port="2087"
```

## 4. Censys
```
services.port=2083 and services.http.response.html_title:"CentOS WebPanel"
services.service_name="HTTP" and services.port=2083 and services.http.response.headers.server:"cwpsrv"
```

## 5. Google / Bing (fallback tanpa akun)
```
inurl:2083 "Login | CentOS WebPanel"
intitle:"CWP" inurl:2083
"CentOS WebPanel" "Login" -site:centos-webpanel.com
intitle:"Login | CentOS WebPanel"
```

---

## 6. Setelah dapat kandidat — verifikasi (WAJIB)

Dork FOFA hanya memberi **kandidat panel**, bukan host yang rentan. CWP tidak mengekspos
nomor build `webpanel` di 2083, jadi tingkat patch harus disimpulkan per-host:

```bash
# 0) konfirmasi fingerprint + apakah host hidup
httpx -u https://TARGET:2083 -title -tech-detect -status-code

# 1) oracle akun — cek 302-vs-404 (prasyarat chain)
curl -sk -o /dev/null -w "%{http_code}\n" https://TARGET:2083/nonexistent_zz123/
curl -sk -o /dev/null -w "%{http_code}\n" https://TARGET:2083/KANDIDAT_AKUN/

# 2) detect mode (tidak destruktif) lewat tool
python3 poc.py -u https://TARGET:2083 -a KANDIDAT_AKUN --detect

# 3) baru exploit kalau detect VULN
python3 poc.py -u https://TARGET:2083 -a KANDIDAT_AKUN --exploit --i-know-what-im-doing
```

Dispatch probe sudah jadi bagian `--detect` (probe `module=phpini_editor` /
`protected_directory` tanpa auth, lihat ada output modul atau tidak).

## 7. Honeypot & noise — yang perlu dicurigai
- Semua request dijawab `200` seragam (tanpa perbedaan 302/404) → bukan CWP asli atau ada WAF yang menormalkan.
- Hanya `port=2083` cocok tapi `header` bukan `cwpsrv` dan `body` bukan "CentOS WebPanel" → layanan lain di port itu.
- Host yang mengembalikan halaman login statis tanpa `Set-Cookie: PHPSESSID` → kemungkinan fake panel.
- Geo/konten tidak konsisten (mis. judul panel tapi cert/ASN hosting murah + reverse proxy aneh) → honeypot.

## 8. Etika & scope
- Dork di hasil sendiri ≠ izin. Recon hanya untuk lab / infra sendiri / target ber-otorisasi,
  atau saat user menyatakan targetnya sah (aturan Live Targets & Mass Execution di AGENTS.md).
- `targets.txt` = go-signal untuk **semua** target di file itu; di luar itu, minta konfirmasi dulu.
- Probe dispatch dan oracle akun sudah masuk kategori probing — jalankan pada scope yang sah saja.

---

## 9. Catatan validasi (lab ini)
Lab `cwp2shell-lab` **sengaja tidak** memenuhi fingerprint CWP asli — ia hanya replika
bentuk dispatch, bukan produk CWP. Diverifikasi: body tidak mengandung salah satu dari
`"Login | CentOS WebPanel"`, `"CWP |用户"`, `"http://centos-webpanel.com"`, `"CentOS WebPanel"`,
dan header `Server` = `Apache/2.4.62` (bukan `cwpsrv`).

Artinya: **dork FOFA di atas TIDAK akan menemukan lab ini**, dan lab tidak bisa dipakai
menguji akurasi dork. Untuk menguji dork di lab, pakai varian dengan fingerprint dipalsukan:

```bash
# contoh: tambahkan header cwpsrv + title login ke lab, lalu uji apakah query cocok
sudo docker run -d --name cwpsim-fp --network cwp2shell-lab_default -p 127.0.0.1:8084:8080 \
  -e CWSIM_HARDENED=0 -e CWSIM_FAKE_CWP_FP=1 cwp2shell-lab:1.8
```

Belum dibuat (residual) — kalau dork tuning jadi prioritas, tambahkan
`CWSIM_FAKE_CWP_FP=1` di entrypoint: `Server: cwpsrv` + body `Login | CentOS WebPanel`.

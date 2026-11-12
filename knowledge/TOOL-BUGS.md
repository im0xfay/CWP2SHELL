# CWP2SHELL — bug tool yang ditemukan dari data partner (2026-11-06)

Bug ini ditemukan HANYA karena user memberi output partner (`uid=1001({acct})` dsb).
Tool sendiri melaporkan CLEAN 100% — false negative.

## Pola induced bug (generalisasi — berlaku utk semua tool CVE berikutnya)

1. **Whitelist success-code** (`code in (200,301,302,...)`) = anti-pattern.
   Endpoint bisa balas 500 dan tetap berarti "fitur jalan". Aturan: daftar sinyal
   POSITIF (bentuk body, side-effect, differensiasi code vs kontrol negatif),
   bukan daftar code "benar".

2. **5xx ≠ aman.** Fatal PHP pre-auth justru bukti kode dieksekusi sampai include.
   Selalu sediakan **negative control** (module/path yang pasti tidak ada) dan
   bandingkan code/body-nya. Kalau kontrol beda → jalur nyata.

3. **Nama akun/investigator tidak boleh diderivasi dari domain mentah.**
   `{cwp-host-2}` → akun `example`. Butuh: potong TLD, suffix bertahap, label
   ke-2, dan untuk IP-only → PTR + cert CN/SAN.

4. **Jangan `is` untuk literal** (`x is False` pada tuple) — selalu `==`/`in`.
   Ini tertangkap SyntaxWarning; jangan abaikan warning.

## Test wajib setelah patch oracle
- Lab true-positive masih VULN/ROOT?
- Lab hardened masih CLEAN?
- Data partner (nama akun + code) masih terklasifikasi benar?
Kalau salah satu rusak → patch salah.

---

## Bug ditemukan saat CLOSE-OUT 2026-11-12 (3 kelas verdict dibuat)

Konteks: sebelum menutup project, tool di-smoke-test terhadap host netral (bukan target CWP).
Ditemukan tiga cacat yang semuanya berujung klaim palsu.

5. **Host tak terjangkau dilaporkan `CLEAN`.** `fingerprint()` return False pada exception,
   dan pemanggil jatuh ke cabang `else: CLEAN`. → **Fabricated verdict.**
   Fix: `Target.unreachable` menyimpan pesan transport; verdict `UNREACHABLE`, tidak pernah CLEAN.

6. **FALSE POSITIVE: host non-CWP dilaporkan `VULN`.** `example.com` (Cloudflare, tanpa PHP,
   tanpa marker CWP) → `VULN CVE-2026-73696/73695`. Sebab: sinyal #1 `test_dispatch`
   ("body > 16 byte dan bukan 'login'/'does not exist'") cocok dengan **halaman 404 generik**
   milik server apa pun. Tidak ada gate identitas CWP sebelum memutuskan.
   Fix: (a) `cwp_confirmed` wajib sebelum probe dispatch — kalau tidak, `UNTESTED`;
   (b) sinyal #1 menolak halaman generik (`404/410`, `<!doctype html`, `<html`);
   (c) sinyal #3 menolak code yang sama dengan kontrol negatif.

7. **Oracle `404-vs-apa-saja` bukan atribusi.** `oracle_alive` cukup dengan
   `bogus==404 && account!=404`, sehingga web server generik lolos.
   Fix: account path harus redirect/401/403 atau 200 ber-`PHPSESSID`; identitas CWP
   dipenuhi oleh banner `Server: cwpsrv` (sinyal terkuat, universal pada host CWP nyata)
   atau body marker + oracle ber-PHP.

8. **Sub-probe timeout membunuh verdict host yang jelas hidup.** `{cwp-host-1}`
   menjawab root dengan `cwpsrv`/`PHP 8.3.36` lalu timeout di probe akun → seluruh host
   jadi `UNREACHABLE`. Fix: probe oracle dibungkus try/except; gagal oracle = "unknown",
   bukan "host mati". Dispatch tetap jalan (punya kontrol negatif sendiri).

### Aturan baru (mengikat)
- Verdict hanya boleh salah satu dari: `VULN` / `ROOT` / `CLEAN` / `SAFE` / `UNTESTED` /
  `UNREACHABLE` / `ASSUMED`. `CLEAN` **wajib** berarti "probe berjalan dan negatif",
  tidak pernah berarti "tidak bisa dihubungi" atau "bukan produk ini".
- Identitas produk harus dibuktikan **sebelum** menilai kerentanan produk itu.
- Regresi wajib tiga arah setelah patch apa pun: host CWP nyata → CLEAN/SAFE,
  host netral → UNTESTED, host mati → UNREACHABLE.

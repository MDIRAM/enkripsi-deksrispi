# Program Enkripsi & Dekripsi RSA (GUI)

Aplikasi desktop sederhana untuk enkripsi dan dekripsi teks dengan algoritma RSA, dibuat dengan Python dan Tkinter.

## Kebutuhan
- Python 3.8 atau lebih baru
- Tkinter (sudah bawaan Python di Windows/macOS)
- Linux: `sudo apt install python3-tk`

Tidak perlu `pip install` apa pun.

## Cara Menjalankan
```
python rsa_gui.py
```

## Cara Menggunakan
1. **Tab Kunci**: pilih ukuran kunci, klik **Buat Kunci**. Kunci bisa disimpan/dimuat dalam file JSON.
2. **Tab Enkripsi**: ketik teks, klik **Enkripsi**, lalu **Salin Hasil**.
3. **Tab Dekripsi**: tempel ciphertext (Base64), klik **Dekripsi**.

> Jangan membuat kunci baru di antara langkah enkripsi dan dekripsi, karena ciphertext lama tidak bisa dibuka dengan kunci yang berbeda.

## Cara Kerja RSA
**Pembuatan kunci**
1. Pilih dua bilangan prima besar acak `p` dan `q` (uji Miller-Rabin)
2. `n = p × q`
3. `φ(n) = (p-1)(q-1)`
4. Pilih `e = 65537` dengan `gcd(e, φ) = 1`
5. Hitung `d = e⁻¹ mod φ(n)`

Kunci publik = `(e, n)`, kunci privat = `(d, n)`.

**Enkripsi:** `c = mᵉ mod n`
**Dekripsi:** `m = cᵈ mod n`

Teks diubah ke byte (UTF-8), dipecah per blok agar nilainya lebih kecil dari `n`, dienkripsi per blok, lalu hasilnya dikodekan ke Base64.

## Catatan
Program ini untuk pembelajaran. Implementasi RSA tanpa padding standar (OAEP) tidak aman untuk data sungguhan. Untuk produksi gunakan library `cryptography`.
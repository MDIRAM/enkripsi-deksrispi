# Program Enkripsi & Dekripsi RSA (GUI)

Aplikasi desktop untuk enkripsi dan dekripsi teks dengan algoritma RSA, dibuat dengan Python, Tkinter, dan library `cryptography`.

## Kebutuhan
- Python 3.8 atau lebih baru
- Tkinter (bawaan Python di Windows/macOS; Linux: `sudo apt install python3-tk`)
- Library `cryptography`

```
pip install cryptography
```

## Cara Menjalankan
```
python rsa_gui.py
```

## Cara Menggunakan
1. **Tab Kunci**: pilih ukuran kunci (default 2048 bit), klik **Buat Kunci**. Kunci publik dan privat tampil dalam format PEM. Keduanya bisa disimpan/dimuat sebagai file `.pem`.
2. **Tab Enkripsi**: ketik teks, klik **Enkripsi**, lalu **Salin Hasil**. Enkripsi memakai kunci publik.
3. **Tab Dekripsi**: tempel ciphertext (Base64), klik **Dekripsi**. Dekripsi memakai kunci privat.

4. **Tab File**: untuk mengenkripsi/mendekripsi file (teks, gambar, PDF, dll.), bisa banyak file sekaligus.
   - Klik **Tambah File...** (boleh pilih banyak file), lalu **Enkripsi Semua**. Hasilnya `namafile.ext.enc`.
   - Untuk membuka kembali, tambahkan file `.enc` lalu klik **Dekripsi Semua**. Hasilnya file asli; jika file asli masih ada di folder yang sama, hasilnya diberi akhiran `_dekripsi` agar tidak tertimpa.
   - Folder hasil bisa dipilih; jika kosong, hasil disimpan di folder file asal.
   - Log menampilkan status tiap file (OK/GAGAL) beserta waktunya.

> Jangan membuat kunci baru di antara enkripsi dan dekripsi, karena ciphertext lama tidak bisa dibuka dengan kunci yang berbeda.

## Cara Kerja
- **Kunci**: `rsa.generate_private_key(public_exponent=65537, key_size=...)` menghasilkan pasangan kunci. Kunci publik = (e, n), kunci privat = (d, n).
- **Enkripsi**: `public_key.encrypt(data, OAEP)`, matematikanya `c = mᵉ mod n`.
- **Dekripsi**: `private_key.decrypt(data, OAEP)`, matematikanya `m = cᵈ mod n`.
- **Padding OAEP (SHA-256)**: menambahkan unsur acak sehingga teks yang sama menghasilkan ciphertext berbeda setiap kali dienkripsi, dan mencegah serangan pada RSA mentah.
- Teks panjang dipecah per blok (batas data per blok = ukuran kunci − 66 byte), tiap blok dienkripsi, lalu hasilnya digabung dan dikodekan ke Base64.
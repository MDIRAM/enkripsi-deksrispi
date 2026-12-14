"""
Program Enkripsi & Dekripsi RSA dengan GUI (Tkinter + library `cryptography`)
-----------------------------------------------------------------------------
- Pembuatan kunci RSA, enkripsi, dan dekripsi memakai library `cryptography`.
- Padding: OAEP dengan SHA-256 (standar yang aman untuk enkripsi RSA).
- Kunci berformat PEM, bisa disimpan dan dimuat dari file.
- Teks panjang dipecah menjadi blok; hasil enkripsi ditampilkan dalam Base64.

Instalasi : pip install cryptography
Jalankan  : python rsa_gui.py
"""

import base64
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

HASH = hashes.SHA256()


def make_oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=HASH), algorithm=HASH, label=None)


# ----------------------------------------------------------------------
# Logika RSA (library cryptography)
# ----------------------------------------------------------------------
def generate_keys(bits):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return pub_pem, priv_pem


def load_public(pem):
    return serialization.load_pem_public_key(pem.strip().encode())


def load_private(pem):
    return serialization.load_pem_private_key(pem.strip().encode(), password=None)


def encrypt_text(text, public_key):
    k = public_key.key_size // 8                 # ukuran blok ciphertext (byte)
    max_chunk = k - 2 * HASH.digest_size - 2     # batas data per blok untuk OAEP
    data = text.encode("utf-8")
    out = b""
    for i in range(0, len(data), max_chunk):
        out += public_key.encrypt(data[i:i + max_chunk], make_oaep())
    return base64.b64encode(out).decode("ascii")


def decrypt_text(b64, private_key):
    try:
        raw = base64.b64decode(b64.strip(), validate=True)
    except Exception:
        raise ValueError("Ciphertext bukan Base64 yang valid. "
                         "Tempel hasil dari tab Enkripsi (tombol Salin Hasil).")
    k = private_key.key_size // 8
    if not raw or len(raw) % k != 0:
        raise ValueError("Ciphertext tidak cocok dengan ukuran kunci ini.")
    out = b""
    try:
        for i in range(0, len(raw), k):
            out += private_key.decrypt(raw[i:i + k], make_oaep())
    except ValueError:
        raise ValueError("Dekripsi gagal (kunci privat salah atau data rusak).")
    return out.decode("utf-8")


# ----------------------------------------------------------------------
# GUI
# ----------------------------------------------------------------------
class RSAApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("RSA Enkripsi & Dekripsi")
        self.geometry("780x680")
        self.minsize(660, 560)

        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=10, pady=10)

        self.tab_key = ttk.Frame(nb, padding=10)
        self.tab_enc = ttk.Frame(nb, padding=10)
        self.tab_dec = ttk.Frame(nb, padding=10)
        nb.add(self.tab_key, text="1. Kunci")
        nb.add(self.tab_enc, text="2. Enkripsi")
        nb.add(self.tab_dec, text="3. Dekripsi")

        self.build_key_tab()
        self.build_enc_tab()
        self.build_dec_tab()

        self.status = tk.StringVar(value="Siap. Buat atau muat kunci terlebih dahulu.")
        ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w").pack(
            fill="x", side="bottom")

    # ---------- util ----------
    def make_text(self, parent, height):
        frame = ttk.Frame(parent)
        txt = tk.Text(frame, height=height, wrap="char", font=("Consolas", 10))
        sb = ttk.Scrollbar(frame, command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return frame, txt

    def set_text(self, widget, value):
        widget.delete("1.0", "end")
        widget.insert("1.0", value)

    def copy_to_clipboard(self, widget):
        self.clipboard_clear()
        self.clipboard_append(widget.get("1.0", "end").strip())
        self.status.set("Disalin ke clipboard.")

    def get_public_key(self):
        pub = self.txt_pub.get("1.0", "end").strip()
        if pub:
            return load_public(pub)
        priv = self.txt_priv.get("1.0", "end").strip()
        if priv:                                  # turunkan kunci publik dari privat
            return load_private(priv).public_key()
        raise ValueError("Kunci publik masih kosong. Buat atau muat kunci di tab Kunci.")

    def get_private_key(self):
        priv = self.txt_priv.get("1.0", "end").strip()
        if not priv:
            raise ValueError("Kunci privat masih kosong. Buat atau muat kunci di tab Kunci.")
        return load_private(priv)

    # ---------- tab kunci ----------
    def build_key_tab(self):
        t = self.tab_key
        top = ttk.Frame(t)
        top.pack(fill="x")
        ttk.Label(top, text="Ukuran kunci (bit):").pack(side="left")
        self.bits = tk.StringVar(value="2048")
        ttk.Combobox(top, textvariable=self.bits, width=8, state="readonly",
                     values=["1024", "2048", "3072", "4096"]).pack(side="left", padx=6)
        self.btn_gen = ttk.Button(top, text="Buat Kunci", command=self.on_generate)
        self.btn_gen.pack(side="left", padx=6)
        ttk.Button(top, text="Muat Kunci...", command=self.load_key).pack(side="left")

        self.progress = ttk.Progressbar(t, mode="indeterminate")
        self.progress.pack(fill="x", pady=(8, 0))

        row = ttk.Frame(t)
        row.pack(fill="x", pady=(10, 0))
        ttk.Label(row, text="Kunci Publik (PEM) – untuk enkripsi:").pack(side="left")
        ttk.Button(row, text="Simpan...", command=lambda: self.save_key(self.txt_pub, "public_key.pem")).pack(side="right")
        f, self.txt_pub = self.make_text(t, 8)
        f.pack(fill="both", expand=True)

        row = ttk.Frame(t)
        row.pack(fill="x", pady=(10, 0))
        ttk.Label(row, text="Kunci Privat (PEM) – untuk dekripsi, RAHASIAKAN:").pack(side="left")
        ttk.Button(row, text="Simpan...", command=lambda: self.save_key(self.txt_priv, "private_key.pem")).pack(side="right")
        f, self.txt_priv = self.make_text(t, 12)
        f.pack(fill="both", expand=True)

    def on_generate(self):
        bits = int(self.bits.get())
        self.btn_gen.state(["disabled"])
        self.progress.start(10)
        self.status.set(f"Membuat kunci RSA {bits}-bit... mohon tunggu.")

        def worker():
            try:
                keys = generate_keys(bits)
                self.after(0, lambda: self.on_generated(keys, bits))
            except Exception as ex:
                self.after(0, lambda: self.on_gen_error(ex))

        threading.Thread(target=worker, daemon=True).start()

    def on_generated(self, keys, bits):
        self.progress.stop()
        self.btn_gen.state(["!disabled"])
        self.set_text(self.txt_pub, keys[0])
        self.set_text(self.txt_priv, keys[1])
        self.status.set(f"Kunci RSA {bits}-bit berhasil dibuat.")

    def on_gen_error(self, ex):
        self.progress.stop()
        self.btn_gen.state(["!disabled"])
        messagebox.showerror("Error", str(ex))

    def save_key(self, widget, default_name):
        pem = widget.get("1.0", "end").strip()
        if not pem:
            messagebox.showwarning("Peringatan", "Kunci masih kosong.")
            return
        path = filedialog.asksaveasfilename(
            initialfile=default_name, defaultextension=".pem",
            filetypes=[("PEM", "*.pem")], title="Simpan kunci")
        if path:
            with open(path, "w") as f:
                f.write(pem + "\n")
            self.status.set(f"Kunci disimpan ke {path}")

    def load_key(self):
        path = filedialog.askopenfilename(
            filetypes=[("PEM", "*.pem"), ("Semua file", "*.*")], title="Muat kunci")
        if not path:
            return
        try:
            with open(path) as f:
                pem = f.read().strip()
            if "PRIVATE KEY" in pem:
                load_private(pem)                      # validasi
                self.set_text(self.txt_priv, pem)
                self.status.set("Kunci privat dimuat.")
            elif "PUBLIC KEY" in pem:
                load_public(pem)                       # validasi
                self.set_text(self.txt_pub, pem)
                self.status.set("Kunci publik dimuat.")
            else:
                raise ValueError("File bukan kunci PEM yang valid.")
        except Exception as ex:
            messagebox.showerror("Error", f"Gagal memuat kunci: {ex}")

    # ---------- tab enkripsi ----------
    def build_enc_tab(self):
        t = self.tab_enc
        ttk.Label(t, text="Teks asli (plaintext):").pack(anchor="w")
        f, self.enc_in = self.make_text(t, 9)
        f.pack(fill="both", expand=True)

        bar = ttk.Frame(t)
        bar.pack(fill="x", pady=8)
        ttk.Button(bar, text="Enkripsi", command=self.do_encrypt).pack(side="left")
        ttk.Button(bar, text="Salin Hasil", command=lambda: self.copy_to_clipboard(self.enc_out)).pack(side="left", padx=6)
        ttk.Button(bar, text="Bersihkan", command=lambda: (self.set_text(self.enc_in, ""), self.set_text(self.enc_out, ""))).pack(side="left")

        ttk.Label(t, text="Hasil enkripsi (Base64):").pack(anchor="w")
        f, self.enc_out = self.make_text(t, 9)
        f.pack(fill="both", expand=True)

    def do_encrypt(self):
        try:
            text = self.enc_in.get("1.0", "end-1c")
            if not text:
                raise ValueError("Teks yang akan dienkripsi masih kosong.")
            self.set_text(self.enc_out, encrypt_text(text, self.get_public_key()))
            self.status.set("Enkripsi berhasil.")
        except Exception as ex:
            messagebox.showerror("Error", str(ex))

    # ---------- tab dekripsi ----------
    def build_dec_tab(self):
        t = self.tab_dec
        ttk.Label(t, text="Ciphertext (Base64):").pack(anchor="w")
        f, self.dec_in = self.make_text(t, 9)
        f.pack(fill="both", expand=True)

        bar = ttk.Frame(t)
        bar.pack(fill="x", pady=8)
        ttk.Button(bar, text="Dekripsi", command=self.do_decrypt).pack(side="left")
        ttk.Button(bar, text="Salin Hasil", command=lambda: self.copy_to_clipboard(self.dec_out)).pack(side="left", padx=6)
        ttk.Button(bar, text="Bersihkan", command=lambda: (self.set_text(self.dec_in, ""), self.set_text(self.dec_out, ""))).pack(side="left")

        ttk.Label(t, text="Hasil dekripsi (plaintext):").pack(anchor="w")
        f, self.dec_out = self.make_text(t, 9)
        f.pack(fill="both", expand=True)

    def do_decrypt(self):
        try:
            cipher = self.dec_in.get("1.0", "end-1c")
            if not cipher.strip():
                raise ValueError("Ciphertext masih kosong.")
            self.set_text(self.dec_out, decrypt_text(cipher, self.get_private_key()))
            self.status.set("Dekripsi berhasil.")
        except Exception as ex:
            messagebox.showerror("Error", f"Dekripsi gagal: {ex}")


if __name__ == "__main__":
    RSAApp().mainloop()
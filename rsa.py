"""
RSA Enkripsi & Dekripsi - GUI Tkinter versi simpel
---------------------------------------------------
Instalasi : pip install cryptography
Jalankan  : python rsa_gui.py
"""

import base64
import os
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

HASH = hashes.SHA256()


def make_oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=HASH), algorithm=HASH, label=None)


# ----------------------------------------------------------------------
# Logika RSA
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
    k = public_key.key_size // 8
    max_chunk = k - 2 * HASH.digest_size - 2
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
                         "Tempel hasil dari tab Enkripsi.")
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


def unique_path(path, tag="_1"):
    if not os.path.exists(path):
        return path
    root, ext = os.path.splitext(path)
    cand = f"{root}{tag}{ext}"
    i = 2
    while os.path.exists(cand):
        cand = f"{root}{tag}{i}{ext}"
        i += 1
    return cand


def encrypt_file(src, dst, public_key):
    k = public_key.key_size // 8
    max_chunk = k - 2 * HASH.digest_size - 2
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        while True:
            chunk = fi.read(max_chunk)
            if not chunk:
                break
            fo.write(public_key.encrypt(chunk, make_oaep()))


def decrypt_file(src, dst, private_key):
    k = private_key.key_size // 8
    if os.path.getsize(src) % k != 0:
        raise ValueError("Ukuran file tidak cocok dengan kunci ini.")
    try:
        with open(src, "rb") as fi, open(dst, "wb") as fo:
            while True:
                block = fi.read(k)
                if not block:
                    break
                fo.write(private_key.decrypt(block, make_oaep()))
    except ValueError:
        if os.path.exists(dst):
            os.remove(dst)
        raise ValueError("Dekripsi gagal (kunci privat salah atau file bukan hasil enkripsi).")


# ----------------------------------------------------------------------
# GUI
# ----------------------------------------------------------------------
BG = "#f5f7fa"
ACCENT = "#2563eb"
TEXT_BG = "#ffffff"


class RSAApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("RSA Enkripsi & Dekripsi")
        self.geometry("760x640")
        self.minsize(640, 540)
        self.configure(bg=BG)

        s = ttk.Style(self)
        try:
            s.theme_use("clam")
        except tk.TclError:
            pass
        s.configure(".", background=BG, font=("Segoe UI", 10))
        s.configure("TFrame", background=BG)
        s.configure("TLabel", background=BG)
        s.configure("Head.TLabel", font=("Segoe UI", 11, "bold"))
        s.configure("Time.TLabel", font=("Segoe UI", 10, "bold"), foreground=ACCENT)
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", padding=(18, 8), background="#e5e9f0")
        s.map("TNotebook.Tab", background=[("selected", ACCENT)],
              foreground=[("selected", "white")])
        s.configure("Accent.TButton", background=ACCENT, foreground="white", padding=(14, 6))
        s.map("Accent.TButton", background=[("active", "#1d4ed8")])
        s.configure("TButton", padding=(12, 6))

        self.waktu_enc = tk.StringVar(value="Waktu enkripsi: -")
        self.waktu_dec = tk.StringVar(value="Waktu dekripsi: -")
        self.waktu_file = tk.StringVar(value="Total waktu: -")

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=12, pady=(12, 0))

        self.tab_key = ttk.Frame(nb, padding=14)
        self.tab_enc = ttk.Frame(nb, padding=14)
        self.tab_dec = ttk.Frame(nb, padding=14)
        self.tab_file = ttk.Frame(nb, padding=14)
        nb.add(self.tab_key, text="Kunci")
        nb.add(self.tab_enc, text="Enkripsi")
        nb.add(self.tab_dec, text="Dekripsi")
        nb.add(self.tab_file, text="File")

        self.build_key_tab()
        self.build_enc_tab()
        self.build_dec_tab()
        self.build_file_tab()

        self.status = tk.StringVar(value="Siap. Buat atau muat kunci terlebih dahulu.")
        ttk.Label(self, textvariable=self.status, anchor="w", padding=(12, 6),
                  foreground="#555").pack(fill="x", side="bottom")

    # ---------- util ----------
    def make_text(self, parent, height):
        frame = ttk.Frame(parent)
        txt = tk.Text(frame, height=height, wrap="char", font=("Consolas", 10),
                      bg=TEXT_BG, relief="solid", bd=1, highlightthickness=0,
                      padx=6, pady=4)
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
        if priv:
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
        ttk.Label(top, text="Ukuran kunci:").pack(side="left")
        self.bits = tk.StringVar(value="2048")
        ttk.Combobox(top, textvariable=self.bits, width=7, state="readonly",
                     values=["1024", "2048", "3072", "4096"]).pack(side="left", padx=8)
        self.btn_gen = ttk.Button(top, text="Buat Kunci", style="Accent.TButton",
                                  command=self.on_generate)
        self.btn_gen.pack(side="left")
        ttk.Button(top, text="Muat Kunci...", command=self.load_key).pack(side="left", padx=8)

        self.progress = ttk.Progressbar(t, mode="indeterminate")
        self.progress.pack(fill="x", pady=(10, 0))

        row = ttk.Frame(t)
        row.pack(fill="x", pady=(12, 4))
        ttk.Label(row, text="Kunci Publik (untuk enkripsi)", style="Head.TLabel").pack(side="left")
        ttk.Button(row, text="Simpan", command=lambda: self.save_key(self.txt_pub, "public_key.pem")).pack(side="right")
        f, self.txt_pub = self.make_text(t, 7)
        f.pack(fill="both", expand=True)

        row = ttk.Frame(t)
        row.pack(fill="x", pady=(12, 4))
        ttk.Label(row, text="Kunci Privat (untuk dekripsi, rahasiakan!)", style="Head.TLabel").pack(side="left")
        ttk.Button(row, text="Simpan", command=lambda: self.save_key(self.txt_priv, "private_key.pem")).pack(side="right")
        f, self.txt_priv = self.make_text(t, 11)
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
                self.after(0, lambda e=ex: self.on_gen_error(e))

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
                load_private(pem)
                self.set_text(self.txt_priv, pem)
                self.status.set("Kunci privat dimuat.")
            elif "PUBLIC KEY" in pem:
                load_public(pem)
                self.set_text(self.txt_pub, pem)
                self.status.set("Kunci publik dimuat.")
            else:
                raise ValueError("File bukan kunci PEM yang valid.")
        except Exception as ex:
            messagebox.showerror("Error", f"Gagal memuat kunci: {ex}")

    # ---------- tab enkripsi ----------
    def build_enc_tab(self):
        t = self.tab_enc
        ttk.Label(t, text="Teks asli", style="Head.TLabel").pack(anchor="w", pady=(0, 4))
        f, self.enc_in = self.make_text(t, 9)
        f.pack(fill="both", expand=True)

        bar = ttk.Frame(t)
        bar.pack(fill="x", pady=10)
        ttk.Button(bar, text="Enkripsi", style="Accent.TButton", command=self.do_encrypt).pack(side="left")
        ttk.Button(bar, text="Salin Hasil", command=lambda: self.copy_to_clipboard(self.enc_out)).pack(side="left", padx=8)
        ttk.Button(bar, text="Bersihkan", command=self.clear_enc).pack(side="left")
        ttk.Label(bar, textvariable=self.waktu_enc, style="Time.TLabel").pack(side="right")

        ttk.Label(t, text="Hasil enkripsi (Base64)", style="Head.TLabel").pack(anchor="w", pady=(0, 4))
        f, self.enc_out = self.make_text(t, 9)
        f.pack(fill="both", expand=True)

    def clear_enc(self):
        self.set_text(self.enc_in, "")
        self.set_text(self.enc_out, "")
        self.waktu_enc.set("Waktu enkripsi: -")

    def do_encrypt(self):
        self.waktu_enc.set("Waktu enkripsi: -")
        try:
            text = self.enc_in.get("1.0", "end-1c")
            if not text:
                raise ValueError("Teks yang akan dienkripsi masih kosong.")
            key = self.get_public_key()
            t0 = time.perf_counter()
            hasil = encrypt_text(text, key)
            ms = (time.perf_counter() - t0) * 1000
            self.set_text(self.enc_out, hasil)
            self.waktu_enc.set(f"Waktu enkripsi: {ms:.2f} ms")
            self.status.set("Enkripsi berhasil.")
        except Exception as ex:
            messagebox.showerror("Error", str(ex))

    # ---------- tab dekripsi ----------
    def build_dec_tab(self):
        t = self.tab_dec
        ttk.Label(t, text="Ciphertext (Base64)", style="Head.TLabel").pack(anchor="w", pady=(0, 4))
        f, self.dec_in = self.make_text(t, 9)
        f.pack(fill="both", expand=True)

        bar = ttk.Frame(t)
        bar.pack(fill="x", pady=10)
        ttk.Button(bar, text="Dekripsi", style="Accent.TButton", command=self.do_decrypt).pack(side="left")
        ttk.Button(bar, text="Salin Hasil", command=lambda: self.copy_to_clipboard(self.dec_out)).pack(side="left", padx=8)
        ttk.Button(bar, text="Bersihkan", command=self.clear_dec).pack(side="left")
        ttk.Label(bar, textvariable=self.waktu_dec, style="Time.TLabel").pack(side="right")

        ttk.Label(t, text="Hasil dekripsi (plaintext)", style="Head.TLabel").pack(anchor="w", pady=(0, 4))
        f, self.dec_out = self.make_text(t, 9)
        f.pack(fill="both", expand=True)

    def clear_dec(self):
        self.set_text(self.dec_in, "")
        self.set_text(self.dec_out, "")
        self.waktu_dec.set("Waktu dekripsi: -")

    def do_decrypt(self):
        self.waktu_dec.set("Waktu dekripsi: -")
        try:
            cipher = self.dec_in.get("1.0", "end-1c")
            if not cipher.strip():
                raise ValueError("Ciphertext masih kosong.")
            key = self.get_private_key()
            t0 = time.perf_counter()
            hasil = decrypt_text(cipher, key)
            ms = (time.perf_counter() - t0) * 1000
            self.set_text(self.dec_out, hasil)
            self.waktu_dec.set(f"Waktu dekripsi: {ms:.2f} ms")
            self.status.set("Dekripsi berhasil.")
        except Exception as ex:
            messagebox.showerror("Error", f"Dekripsi gagal: {ex}")

    # ---------- tab file ----------
    def build_file_tab(self):
        t = self.tab_file
        ttk.Label(t, text="Daftar file", style="Head.TLabel").pack(anchor="w", pady=(0, 4))

        box = ttk.Frame(t)
        box.pack(fill="x")
        self.file_list = tk.Listbox(box, height=6, selectmode="extended", bg=TEXT_BG,
                                    relief="solid", bd=1, highlightthickness=0,
                                    selectbackground=ACCENT, activestyle="none")
        sb = ttk.Scrollbar(box, command=self.file_list.yview)
        self.file_list.configure(yscrollcommand=sb.set)
        self.file_list.pack(side="left", fill="x", expand=True)
        sb.pack(side="right", fill="y")

        bar = ttk.Frame(t)
        bar.pack(fill="x", pady=8)
        ttk.Button(bar, text="Tambah File...", command=self.add_files).pack(side="left")
        ttk.Button(bar, text="Tambah Folder...", command=self.add_folder).pack(side="left", padx=(8, 0))
        ttk.Button(bar, text="Hapus Terpilih", command=self.remove_selected).pack(side="left", padx=8)
        ttk.Button(bar, text="Kosongkan", command=lambda: self.file_list.delete(0, "end")).pack(side="left")

        out = ttk.Frame(t)
        out.pack(fill="x", pady=(0, 8))
        ttk.Label(out, text="Folder hasil (kosong = folder asal):").pack(side="left")
        self.out_dir = tk.StringVar()
        ttk.Entry(out, textvariable=self.out_dir).pack(side="left", fill="x", expand=True, padx=8)
        ttk.Button(out, text="Pilih...", command=self.pick_outdir).pack(side="left")

        act = ttk.Frame(t)
        act.pack(fill="x", pady=(0, 8))
        self.btn_fenc = ttk.Button(act, text="Enkripsi Semua", style="Accent.TButton",
                                   command=lambda: self.run_batch("enc"))
        self.btn_fenc.pack(side="left")
        self.btn_fdec = ttk.Button(act, text="Dekripsi Semua", command=lambda: self.run_batch("dec"))
        self.btn_fdec.pack(side="left", padx=8)
        ttk.Label(act, textvariable=self.waktu_file, style="Time.TLabel").pack(side="right")

        self.fprogress = ttk.Progressbar(t, mode="determinate")
        self.fprogress.pack(fill="x", pady=(0, 8))

        ttk.Label(t, text="Log", style="Head.TLabel").pack(anchor="w", pady=(0, 4))
        f, self.file_log = self.make_text(t, 8)
        f.pack(fill="both", expand=True)

    def add_files(self):
        paths = filedialog.askopenfilenames(title="Pilih file")
        existing = set(self.file_list.get(0, "end"))
        for p in paths:
            if p not in existing:
                self.file_list.insert("end", p)

    def add_folder(self):
        d = filedialog.askdirectory(title="Pilih folder (semua file di dalamnya ditambahkan)")
        if not d:
            return
        existing = set(self.file_list.get(0, "end"))
        n = 0
        for name in sorted(os.listdir(d)):
            p = os.path.join(d, name)
            if os.path.isfile(p) and p not in existing:
                self.file_list.insert("end", p)
                n += 1
        self.status.set(f"{n} file ditambahkan dari folder.")

    def remove_selected(self):
        for i in reversed(self.file_list.curselection()):
            self.file_list.delete(i)

    def pick_outdir(self):
        d = filedialog.askdirectory(title="Pilih folder hasil")
        if d:
            self.out_dir.set(d)

    def log(self, msg):
        self.file_log.insert("end", msg + "\n")
        self.file_log.see("end")

    def run_batch(self, mode):
        files = list(self.file_list.get(0, "end"))
        if not files:
            messagebox.showwarning("Peringatan", "Belum ada file. Klik Tambah File.")
            return
        try:
            key = self.get_public_key() if mode == "enc" else self.get_private_key()
            outdir = self.out_dir.get().strip()
            if outdir:
                os.makedirs(outdir, exist_ok=True)
        except Exception as ex:
            messagebox.showerror("Error", str(ex))
            return

        self.btn_fenc.state(["disabled"])
        self.btn_fdec.state(["disabled"])
        self.fprogress.configure(maximum=len(files), value=0)
        self.file_log.delete("1.0", "end")
        label = "Enkripsi" if mode == "enc" else "Dekripsi"
        self.status.set(f"{label} {len(files)} file... mohon tunggu.")
        self.waktu_file.set(f"Waktu {label.lower()}: menghitung...")

        def worker():
            ok = 0
            mulai = time.perf_counter()
            for i, src in enumerate(files, 1):
                t0 = time.perf_counter()
                name = os.path.basename(src)
                try:
                    folder = outdir or os.path.dirname(src)
                    if mode == "enc":
                        dst = unique_path(os.path.join(folder, name + ".enc"))
                        encrypt_file(src, dst, key)
                    else:
                        base = name[:-4] if name.lower().endswith(".enc") else name + ".dec"
                        dst = unique_path(os.path.join(folder, base), "_dekripsi")
                        decrypt_file(src, dst, key)
                    ok += 1
                    msg = f"[OK]    {name} -> {os.path.basename(dst)}  ({time.perf_counter() - t0:.3f} dtk)"
                except Exception as ex:
                    msg = f"[GAGAL] {name}: {ex}"
                self.after(0, lambda m=msg, n=i: (self.log(m), self.fprogress.configure(value=n)))
            total_waktu = time.perf_counter() - mulai
            self.after(0, lambda: self.batch_done(label, ok, len(files), total_waktu))

        threading.Thread(target=worker, daemon=True).start()

    def batch_done(self, label, ok, total, detik):
        self.btn_fenc.state(["!disabled"])
        self.btn_fdec.state(["!disabled"])
        teks = f"Waktu {label.lower()}: {detik:.3f} dtk"
        self.waktu_file.set(teks)
        self.log(f"\nSelesai: {ok} dari {total} file berhasil.\n{teks}")
        self.status.set(f"{label} selesai: {ok}/{total} file berhasil.")


if __name__ == "__main__":
    RSAApp().mainloop()
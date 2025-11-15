import tkinter as tk
from tkinter import ttk, messagebox

salt_size = 16
NONCE = 12
KEY_LEN = 32
ITER = 100_000
TAG_LEN = 16

import os, base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend


def get_key_from_pass(passwd, salt):
    passwd = passwd.encode()
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=ITER,
        backend=default_backend()
    )
    return kdf.derive(passwd)


def enc_proc(text, passwd):
    try:
        salt = os.urandom(salt_size)
        nonce = os.urandom(NONCE)
        key = get_key_from_pass(passwd, salt)

        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
        enc = cipher.encryptor()

        ct = enc.update(text.encode()) + enc.finalize()
        tag = enc.tag

        data = salt + nonce + ct + tag
        return base64.b64encode(data).decode()

    except Exception:
        return ""


def decode_data(enc_text, passwd):
    try:
        raw = base64.b64decode(enc_text)

        salt = raw[:salt_size]
        nonce = raw[salt_size:salt_size+NONCE]
        ct = raw[salt_size+NONCE:-TAG_LEN]
        tag = raw[-TAG_LEN:]

        key = get_key_from_pass(passwd, salt)
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
        dec = cipher.decryptor()

        res = dec.update(ct) + dec.finalize()
        return res.decode()

    except InvalidTag:
        return "HATA: Anahtar uyumsuz."
    except Exception:
        return "HATA: Çözülemedi."


# --- UI ---
root = tk.Tk()
root.title("encoder by keetz")
root.geometry("500x500")

nb = ttk.Notebook(root)
nb.pack(fill="both", expand=True, padx=10, pady=10)

# encode sayfası
f1 = ttk.Frame(nb, padding=10)
nb.add(f1, text="İşle")

lbl1 = ttk.Label(f1, text="Metin:")
lbl1.grid(row=0, column=0, sticky="w")

txt_in = tk.Text(f1, height=8)
txt_in.grid(row=1, column=0, sticky="nsew")

lbl2 = ttk.Label(f1, text="Anahtar:")
lbl2.grid(row=2, column=0, sticky="w", pady=(10,0))

pass_in = ttk.Entry(f1, show="*")
pass_in.grid(row=3, column=0, sticky="ew")


def _do_enc():
    t = txt_in.get("1.0", "end-1c")
    p = pass_in.get()
    if not t or not p:
        messagebox.showwarning("Eksik", "Lütfen alanları doldurun.")
        return
    out = enc_proc(t, p)
    txt_out.delete("1.0", "end")
    txt_out.insert("1.0", out)

btn = ttk.Button(f1, text="Şifrele", command=_do_enc)
btn.grid(row=4, pady=10)

lbl3 = ttk.Label(f1, text="Sonuç:")
lbl3.grid(row=5, column=0, sticky="w")

txt_out = tk.Text(f1, height=8)
txt_out.grid(row=6, column=0, sticky="nsew")

f1.grid_columnconfigure(0, weight=1)
f1.grid_rowconfigure(1, weight=1)
f1.grid_rowconfigure(6, weight=1)

# decode sayfası
f2 = ttk.Frame(nb, padding=10)
nb.add(f2, text="Geri Al")

lbl4 = ttk.Label(f2, text="Şifreli Metin:")
lbl4.pack(anchor="w")

txt_in2 = tk.Text(f2, height=8)
txt_in2.pack(fill="both", expand=True)

lbl5 = ttk.Label(f2, text="Anahtar:")
lbl5.pack(anchor="w", pady=(10,0))

pass_in2 = ttk.Entry(f2, show="*")
pass_in2.pack(fill="x")


def _do_dec():
    t = txt_in2.get("1.0", "end-1c")
    p = pass_in2.get()
    if not t or not p:
        messagebox.showwarning("Eksik", "Lütfen alanları doldurun.")
        return
    res = decode_data(t, p)
    if res.startswith("HATA"):
        messagebox.showerror("Başarısız", res)
        return
    txt_out2.delete("1.0", "end")
    txt_out2.insert("1.0", res)

btn2 = ttk.Button(f2, text="Çöz", command=_do_dec)
btn2.pack(pady=10)

lbl6 = ttk.Label(f2, text="Orijinal Metin:")
lbl6.pack(anchor="w")

txt_out2 = tk.Text(f2, height=8)
txt_out2.pack(fill="both", expand=True)

root.mainloop()

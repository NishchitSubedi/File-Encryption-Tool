import os
import sys
import json
import csv
import time
import struct
import shutil
import hashlib
import hmac
import base64
import sqlite3
import secrets
import threading
import platform
from typing import Optional, List, Callable

import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

_BACKEND      = default_backend()
AES_KEY_BYTES = 32        # 256-bit
NONCE_BYTES   = 12        # GCM standard
SALT_BYTES    = 32        # PBKDF2 salt
PBKDF2_ITERS  = 390_000   # NIST 2023
CHUNK_SIZE    = 64 * 1024  # 64 KB streaming chunks
ENC_EXT       = ".enc"

class EncryptedFileTable:

    _DELETED = object()

    def __init__(self, capacity: int = 32):
        self._cap   = capacity
        self._keys  = [None] * self._cap
        self._vals  = [None] * self._cap
        self._count = 0

    def _hash(self, key: str) -> int:
        h = 5381
        for ch in key:
            h = (h * 33 ^ ord(ch)) % self._cap
        return h

    def insert(self, path: str, meta: dict):
        if self._count / self._cap >= 0.65:
            self._resize()
        idx = self._hash(path)
        while True:
            slot = self._keys[idx]
            if slot is None or slot is self._DELETED:
                self._keys[idx] = path
                self._vals[idx] = meta
                self._count += 1
                return
            if slot == path:
                self._vals[idx] = meta
                return
            idx = (idx + 1) % self._cap

    def get(self, path: str, default=None):
        idx = self._hash(path)
        probes = 0
        while self._keys[idx] is not None and probes < self._cap:
            if self._keys[idx] == path:
                return self._vals[idx]
            idx = (idx + 1) % self._cap
            probes += 1
        return default

    def delete(self, path: str):
        idx = self._hash(path)
        probes = 0
        while self._keys[idx] is not None and probes < self._cap:
            if self._keys[idx] == path:
                self._keys[idx] = self._DELETED
                self._vals[idx] = None
                self._count -= 1
                return
            idx = (idx + 1) % self._cap
            probes += 1

    def items(self):
        for k, v in zip(self._keys, self._vals):
            if k is not None and k is not self._DELETED:
                yield k, v

    def _resize(self):
        old_k, old_v = self._keys, self._vals
        self._cap *= 2
        self._keys  = [None] * self._cap
        self._vals  = [None] * self._cap
        self._count = 0
        for k, v in zip(old_k, old_v):
            if k is not None and k is not self._DELETED:
                self.insert(k, v)

    def __len__(self):          return self._count
    def __contains__(self, k):  return self.get(k) is not None
class FileQueue:


    def __init__(self):
        self._data  = []
        self._front = 0

    def enqueue(self, item: dict):
        self._data.append(item)

    def dequeue(self) -> dict:
        if self.is_empty():
            raise IndexError("FileQueue is empty")
        item        = self._data[self._front]
        self._front += 1
        if self._front > len(self._data) // 2:
            self._data  = self._data[self._front:]
            self._front = 0
        return item

    def peek(self) -> dict:
        if self.is_empty():
            raise IndexError("FileQueue is empty")
        return self._data[self._front]

    def is_empty(self) -> bool:  return self._front >= len(self._data)
    def __len__(self):            return len(self._data) - self._front
class HistoryStack:

    def __init__(self, max_size: int = 200):
        self._data = []
        self._max  = max_size

    def push(self, entry: dict):
        if len(self._data) >= self._max:
            self._data.pop(0)
        self._data.append(entry)

    def pop(self) -> dict:
        if not self._data:
            raise IndexError("HistoryStack is empty")
        return self._data.pop()

    def peek(self) -> dict:
        if not self._data:
            raise IndexError("HistoryStack is empty")
        return self._data[-1]

    def to_list(self) -> list:
        """Return entries newest-first."""
        return list(reversed(self._data))

    def is_empty(self) -> bool:  return len(self._data) == 0
    def __len__(self):            return len(self._data)
class JobNode:

    def __init__(self, src: str, dst: str, op: str,
                 success: bool, message: str, size: int):
        self.src     = src
        self.dst     = dst
        self.op      = op         
        self.success = success
        self.message = message
        self.size    = size
        self.next    = None

    def to_dict(self) -> dict:
        return {"src": self.src, "dst": self.dst, "op": self.op,
                "success": self.success, "message": self.message,
                "size": self.size}
class JobResultList:
    def __init__(self):
        self._head = self._tail = None
        self._size = 0
    def append(self, src: str, dst: str, op: str,
               success: bool, message: str, size: int = 0):
        node = JobNode(src, dst, op, success, message, size)
        if self._tail is None:
            self._head = self._tail = node
        else:
            self._tail.next = node
            self._tail      = node
        self._size += 1
    def to_list(self) -> list:
        result, cur = [], self._head
        while cur:
            result.append(cur.to_dict())
            cur = cur.next
        return result
    def count_success(self) -> int:
        n, cur = 0, self._head
        while cur:
            if cur.success:
                n += 1
            cur = cur.next
        return n
    def count_fail(self) -> int:
        return self._size - self.count_success()
    def __len__(self):  return self._size
    def __iter__(self):
        cur = self._head
        while cur:
            yield cur
            cur = cur.next

MAGIC         = b"FET1"
HEADER_STRUCT = struct.Struct("<4s32s12sQ256s")  
HEADER_SIZE   = HEADER_STRUCT.size


def _derive_key(password: str, salt: bytes) -> bytes:

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AES_KEY_BYTES,
        salt=salt,
        iterations=PBKDF2_ITERS,
        backend=_BACKEND,
    )
    return kdf.derive(password.encode("utf-8"))
def _file_sha256(path: str) -> str:

    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""
def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"

class CryptoEngine:
    @staticmethod
    def check_password_strength(pw: str) -> tuple:

        score = 0
        tips  = []
        if len(pw) >= 8:   score += 1
        else:              tips.append("8+ chars")
        if len(pw) >= 12:  score += 1
        if any(c.isupper() for c in pw): score += 1
        else: tips.append("uppercase")
        if any(c.isdigit() for c in pw): score += 1
        else: tips.append("number")
        if any(c in "!@#$%^&*()-_=+[]{}|;:',.<>?/" for c in pw):
            score += 1
        else:
            tips.append("symbol")

        labels = {0: ("Very Weak", "#ef4444"),
                  1: ("Weak",      "#f97316"),
                  2: ("Fair",      "#f59e0b"),
                  3: ("Strong",    "#84cc16"),
                  4: ("Very Strong", "#10b981"),
                  5: ("Very Strong", "#10b981")}
        label, colour = labels.get(score, ("Very Weak", "#ef4444"))
        hint = "Missing: " + ", ".join(tips) if tips else "Good password"
        return label, colour, score, hint
    def encrypt_file(self, src_path: str, dst_path: str,
                     password: str,
                     on_progress: Callable = None) -> tuple:
        if not os.path.isfile(src_path):
            return False, "Source file not found"
        if len(password) < 6:
            return False, "Password too short (min 6 characters)"

        salt      = os.urandom(SALT_BYTES)
        nonce     = os.urandom(NONCE_BYTES)
        key       = _derive_key(password, salt)
        aes       = AESGCM(key)

        orig_name = os.path.basename(src_path).encode("utf-8")[:255]
        orig_name = orig_name.ljust(256, b"\x00")   # pad to 256 bytes

        try:
            file_size = os.path.getsize(src_path)

            
            plaintext = bytearray()
            read_so_far = 0
            with open(src_path, "rb") as f:
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    plaintext.extend(chunk)
                    read_so_far += len(chunk)
                    if on_progress and file_size > 0:
                        on_progress(read_so_far / file_size * 0.5)

            ciphertext = aes.encrypt(nonce, bytes(plaintext), None)

            if on_progress:
                on_progress(0.8)

            header = HEADER_STRUCT.pack(
                MAGIC, salt, nonce,
                file_size, orig_name)

            with open(dst_path, "wb") as f:
                f.write(header)
                f.write(ciphertext)

            if on_progress:
                on_progress(1.0)

            return True, dst_path

        except Exception as e:
            if os.path.exists(dst_path):
                os.remove(dst_path)
            return False, str(e)
    def decrypt_file(self, src_path: str, dst_dir: str,
                     password: str,
                     on_progress: Callable = None) -> tuple:

        if not os.path.isfile(src_path):
            return False, "Encrypted file not found", ""

        try:
            with open(src_path, "rb") as f:
                raw_header = f.read(HEADER_SIZE)
                if len(raw_header) < HEADER_SIZE:
                    return False, "File too small — not a valid .enc file", ""

                magic, salt, nonce, orig_len, orig_name_b = \
                    HEADER_STRUCT.unpack(raw_header)

                if magic != MAGIC:
                    return False, "Not a valid encrypted file (wrong magic bytes)", ""

                ciphertext = f.read()

            if on_progress:
                on_progress(0.3)

            key = _derive_key(password, salt)
            aes = AESGCM(key)

            try:
                plaintext = aes.decrypt(nonce, ciphertext, None)
            except Exception:
                return False, "Wrong password or file has been tampered with", ""

            if on_progress:
                on_progress(0.7)

            orig_name = orig_name_b.rstrip(b"\x00").decode("utf-8", errors="replace")
            os.makedirs(dst_dir, exist_ok=True)
            dst_path = os.path.join(dst_dir, orig_name)

            # Avoid overwriting
            if os.path.exists(dst_path):
                base, ext = os.path.splitext(dst_path)
                counter   = 1
                while os.path.exists(dst_path):
                    dst_path = f"{base}_{counter}{ext}"
                    counter += 1

            with open(dst_path, "wb") as f:
                f.write(plaintext)

            if on_progress:
                on_progress(1.0)

            return True, dst_path, dst_path

        except Exception as e:
            return False, str(e), ""
    @staticmethod
    def shred_file(path: str, passes: int = 3) -> tuple:
        if not os.path.isfile(path):
            return False, "File not found"
        try:
            size = os.path.getsize(path)
            patterns = [b"\xff", b"\x00"]
            with open(path, "r+b") as f:
                for _ in range(passes):
                    for pat in patterns:
                        f.seek(0)
                        f.write(pat * size)
                        f.flush()
                  
                    f.seek(0)
                    f.write(os.urandom(size))
                    f.flush()
            os.remove(path)
            return True, f"Securely shredded: {os.path.basename(path)}"
        except Exception as e:
            return False, str(e)
    def batch_encrypt(self, paths: list, dst_dir: str,
                      password: str,
                      on_item_done: Callable = None) -> JobResultList:
        results = JobResultList()
        os.makedirs(dst_dir, exist_ok=True)
        for path in paths:
            dst = os.path.join(dst_dir,
                               os.path.basename(path) + ENC_EXT)
            ok, msg = self.encrypt_file(path, dst, password)
            size = os.path.getsize(path) if os.path.isfile(path) else 0
            results.append(path, dst, "encrypt", ok, msg, size)
            if on_item_done:
                on_item_done(results.to_list()[-1])
        return results
    def batch_decrypt(self, paths: list, dst_dir: str,
                      password: str,
                      on_item_done: Callable = None) -> JobResultList:
        results = JobResultList()
        os.makedirs(dst_dir, exist_ok=True)
        for path in paths:
            ok, msg, out = self.decrypt_file(path, dst_dir, password)
            size = os.path.getsize(path) if os.path.isfile(path) else 0
            results.append(path, out, "decrypt", ok, msg, size)
            if on_item_done:
                on_item_done(results.to_list()[-1])
        return results
_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH   = os.path.join(_BASE_DIR, "encryption_history.db")


class EncryptionDatabase:
    def __init__(self, db_path: str = DB_PATH):
        self._db_path = db_path
        self._init_schema()
    def _connect(self):
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn
    def _init_schema(self):
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS operations (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation  TEXT    NOT NULL,
                    src_path   TEXT    NOT NULL,
                    dst_path   TEXT,
                    file_size  INTEGER NOT NULL DEFAULT 0,
                    success    INTEGER NOT NULL DEFAULT 0,
                    message    TEXT,
                    timestamp  TEXT    NOT NULL
                )
            """)
    def log(self, operation: str, src: str, dst: str,
            size: int, success: bool, message: str):
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO operations"
                " (operation,src_path,dst_path,file_size,success,message,timestamp)"
                " VALUES (?,?,?,?,?,?,?)",
                (operation, src, dst, size,
                 int(success), message,
                 time.strftime("%Y-%m-%d %H:%M:%S")))
    def log_batch(self, results: JobResultList):
        for node in results:
            self.log(node.op, node.src, node.dst,
                     node.size, node.success, node.message)
    def load_history(self, limit: int = 200) -> list:
        with self._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM operations ORDER BY id DESC LIMIT ?",
                (limit,))]
    def clear(self):
        with self._connect() as conn:
            conn.execute("DELETE FROM operations")
    def export_csv(self, filepath: str):
        rows = self.load_history(limit=10000)
        if not rows:
            return
        fields = ["id", "operation", "src_path", "dst_path",
                  "file_size", "success", "message", "timestamp"]
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            for r in rows:
                w.writerow({k: r.get(k, "") for k in fields})


BG       = "#0f172a"
SURFACE  = "#1e293b"
SURFACE2 = "#334155"
ACCENT   = "#6366f1"
ACCENT2  = "#10b981"
DANGER   = "#ef4444"
WARN     = "#f59e0b"
FG       = "#f1f5f9"
FG_DIM   = "#94a3b8"


def _label(parent, text, fg=FG, font=("Segoe UI", 10), bg=BG, **kw):
    return tk.Label(parent, text=text, fg=fg, font=font, bg=bg, **kw)

def _button(parent, text, command, bg=ACCENT, fg="white",
            font=("Segoe UI", 10, "bold"), **kw):
    return tk.Button(parent, text=text, command=command,
                     bg=bg, fg=fg, font=font, relief="flat",
                     cursor="hand2", activebackground=SURFACE2, **kw)

def _entry(parent, var=None, show="", width=36, **kw):
    e = tk.Entry(parent, bg=SURFACE2, fg=FG, insertbackground=FG,
                 relief="flat", font=("Segoe UI", 11), width=width, **kw)
    if var is not None:
        e.config(textvariable=var)
    if show:
        e.config(show=show)
    return e

def _section(parent, text):
    tk.Label(parent, text=text, bg=BG, fg=ACCENT,
             font=("Segoe UI", 12, "bold")).pack(anchor="w", pady=(0, 6))


class FileEncryptionApp(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("File Encryption Tool")
        self.geometry("1000x680")
        self.minsize(800, 560)
        self.configure(bg=BG)
        self.protocol("WM_DELETE_WINDOW", self.destroy)

        self._crypto  = CryptoEngine()
        self._db      = EncryptionDatabase()
        self._history = HistoryStack()

        self._build_styles()
        self._build_ui()

 
    def _build_styles(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=FG,
                    fieldbackground=SURFACE, troughcolor=SURFACE)
        s.configure("TFrame",    background=BG)
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab",
                    background=SURFACE, foreground=FG_DIM,
                    padding=(14, 6), font=("Segoe UI", 9))
        s.map("TNotebook.Tab",
              background=[("selected", ACCENT)],
              foreground=[("selected", "#fff")])
        s.configure("Treeview",
                    background=SURFACE, foreground=FG,
                    fieldbackground=SURFACE, rowheight=24,
                    font=("Consolas", 9))
        s.configure("Treeview.Heading",
                    background=BG, foreground=ACCENT,
                    font=("Segoe UI", 9, "bold"))
        s.map("Treeview",
              background=[("selected", ACCENT)],
              foreground=[("selected", "#fff")])
        s.configure("bar.Horizontal.TProgressbar",
                    troughcolor=SURFACE, background=ACCENT2)

    def _build_ui(self):
     
        hdr = tk.Frame(self, bg=SURFACE, pady=10, padx=16)
        hdr.pack(fill="x")
        tk.Label(hdr, text="🔐  File Encryption Tool",
                 bg=SURFACE, fg=ACCENT,
                 font=("Segoe UI", 14, "bold")).pack(side="left")
        tk.Label(hdr, text="AES-256-GCM  ·  ST5062CEM CW1",
                 bg=SURFACE, fg=FG_DIM,
                 font=("Segoe UI", 9)).pack(side="right")

      
        self._nb = ttk.Notebook(self)
        self._nb.pack(fill="both", expand=True, padx=12, pady=8)

        self._t_enc  = ttk.Frame(self._nb)
        self._t_dec  = ttk.Frame(self._nb)
        self._t_shr  = ttk.Frame(self._nb)
        self._t_hist = ttk.Frame(self._nb)
        self._t_info = ttk.Frame(self._nb)

        self._nb.add(self._t_enc,  text="🔒  Encrypt")
        self._nb.add(self._t_dec,  text="🔓  Decrypt")
        self._nb.add(self._t_shr,  text="🗑  Shred")
        self._nb.add(self._t_hist, text="📋  History")
        self._nb.add(self._t_info, text="ℹ  About")

        self._build_encrypt_tab()
        self._build_decrypt_tab()
        self._build_shred_tab()
        self._build_history_tab()
        self._build_about_tab()

   
        sb = tk.Frame(self, bg=SURFACE, pady=5, padx=12)
        sb.pack(fill="x")
        self._prog = ttk.Progressbar(sb,
                                     style="bar.Horizontal.TProgressbar",
                                     mode="determinate", length=220)
        self._prog.pack(side="left", padx=(0, 10))
        self._status = tk.StringVar(value="Ready")
        tk.Label(sb, textvariable=self._status,
                 bg=SURFACE, fg=FG_DIM,
                 font=("Segoe UI", 9)).pack(side="left")

   
    def _password_row(self, parent, label="Password:"):
        """Password entry with live strength meter."""
        row = tk.Frame(parent, bg=BG)
        row.pack(fill="x", pady=4)
        _label(row, label, bg=BG, width=14, anchor="w").pack(side="left")
        pw_var = tk.StringVar()
        show_var = tk.BooleanVar(value=False)
        ent = _entry(row, show="•")
        ent.config(textvariable=pw_var)
        ent.pack(side="left", padx=4)

        # Eye toggle
        def toggle_show():
            ent.config(show="" if show_var.get() else "•")
        tk.Checkbutton(row, text="Show", variable=show_var,
                       command=toggle_show,
                       bg=BG, fg=FG_DIM, selectcolor=SURFACE2,
                       activebackground=BG,
                       font=("Segoe UI", 8)).pack(side="left")

        # Strength indicator
        strength_label = tk.Label(row, text="", bg=BG,
                                  font=("Segoe UI", 8, "bold"))
        strength_label.pack(side="left", padx=8)

        def on_change(*_):
            pw = pw_var.get()
            if not pw:
                strength_label.config(text="")
                return
            lbl, col, score, hint = CryptoEngine.check_password_strength(pw)
            strength_label.config(text=f"{lbl} — {hint}", fg=col)

        pw_var.trace_add("write", on_change)
        return pw_var

    def _file_row(self, parent, label, is_dir=False):
        """File / folder picker row."""
        row = tk.Frame(parent, bg=BG)
        row.pack(fill="x", pady=4)
        _label(row, label, bg=BG, width=14, anchor="w").pack(side="left")
        var = tk.StringVar()
        _entry(row, var, width=48).pack(side="left", padx=4)

        def browse():
            if is_dir:
                p = filedialog.askdirectory()
            else:
                p = filedialog.askopenfilename()
            if p:
                var.set(p)

        _button(row, "Browse", browse,
                bg=SURFACE2, fg=FG,
                font=("Segoe UI", 9)).pack(side="left")
        return var

    def _result_table(self, parent) -> ttk.Treeview:
        f = tk.Frame(parent, bg=BG)
        f.pack(fill="both", expand=True, padx=4, pady=4)
        cols = ("op", "file", "size", "result", "message")
        tree = ttk.Treeview(f, columns=cols, show="headings", height=8)
        tree.heading("op",      text="Operation")
        tree.heading("file",    text="File")
        tree.heading("size",    text="Size")
        tree.heading("result",  text="Result")
        tree.heading("message", text="Output / Message")
        tree.column("op",      width=80,  stretch=False)
        tree.column("file",    width=200, stretch=False)
        tree.column("size",    width=80,  stretch=False)
        tree.column("result",  width=70,  stretch=False)
        tree.column("message", width=340, stretch=True)
        tree.tag_configure("ok",   foreground=ACCENT2)
        tree.tag_configure("fail", foreground=DANGER)
        vsb = ttk.Scrollbar(f, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        return tree

    def _add_result_row(self, tree, job: dict):
        tag  = "ok" if job["success"] else "fail"
        icon = "✔" if job["success"] else "✘"
        tree.insert("", "end",
                    values=(job["op"].capitalize(),
                            os.path.basename(job["src"]),
                            human_size(job["size"]),
                            icon,
                            job["message"]),
                    tags=(tag,))

    def _set_progress(self, val: float):
        self._prog["value"] = val * 100

    def _build_encrypt_tab(self):
        t = self._t_enc
        pad = tk.Frame(t, bg=BG, padx=24, pady=16)
        pad.pack(fill="both", expand=True)

        _section(pad, "🔒  Encrypt Files")
        _label(pad,
               "Files are encrypted with AES-256-GCM. "
               "Output is saved as <filename>.enc",
               fg=FG_DIM, font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 12))

        # Mode toggle
        mode_var = tk.StringVar(value="single")
        mf = tk.Frame(pad, bg=BG)
        mf.pack(anchor="w", pady=4)
        for val, lbl in [("single", "Single File"), ("batch", "Batch (folder)")]:
            tk.Radiobutton(mf, text=lbl, variable=mode_var, value=val,
                           bg=BG, fg=FG, selectcolor=SURFACE2,
                           activebackground=BG,
                           font=("Segoe UI", 10)).pack(side="left", padx=8)

        src_var  = self._file_row(pad, "Source file:")
        dst_var  = self._file_row(pad, "Output folder:", is_dir=True)
        pw_var   = self._password_row(pad, "Password:")
        pw2_var  = self._password_row(pad, "Confirm:")


        del_var = tk.BooleanVar(value=False)
        df = tk.Frame(pad, bg=BG)
        df.pack(anchor="w", pady=4)
        tk.Checkbutton(df, text="Securely shred original after encryption",
                       variable=del_var, bg=BG, fg=WARN,
                       selectcolor=SURFACE2, activebackground=BG,
                       font=("Segoe UI", 9)).pack(side="left")

        status = tk.Label(pad, text="", bg=BG, fg=DANGER,
                          font=("Segoe UI", 9))
        status.pack(anchor="w", pady=4)

        enc_tree = self._result_table(pad)

        def do_encrypt():
            src  = src_var.get().strip()
            dst  = dst_var.get().strip()
            pw   = pw_var.get()
            pw2  = pw2_var.get()
            mode = mode_var.get()

            if not src or not dst:
                status.config(text="Please fill in source and output folder.")
                return
            if not pw:
                status.config(text="Password is required.")
                return
            if pw != pw2:
                status.config(text="Passwords do not match.")
                return
            _, _, score, _ = CryptoEngine.check_password_strength(pw)
            if score < 2:
                if not messagebox.askyesno(
                        "Weak Password",
                        "Your password is weak. Continue anyway?"):
                    return

            status.config(text="")
            for row in enc_tree.get_children():
                enc_tree.delete(row)
            self._status.set("Encrypting…")
            self._set_progress(0)

            def run():
                if mode == "batch" and os.path.isdir(src):
                    paths = [os.path.join(src, f)
                             for f in os.listdir(src)
                             if os.path.isfile(os.path.join(src, f))]
                else:
                    paths = [src]

                results = self._crypto.batch_encrypt(
                    paths, dst, pw,
                    on_item_done=lambda j: self.after(
                        0, lambda jj=j: self._add_result_row(enc_tree, jj)))

                if del_var.get():
                    for path in paths:
                        self._crypto.shred_file(path)

                self._db.log_batch(results)
                for node in results:
                    self._history.push(node.to_dict())

                ok = results.count_success()
                fail = results.count_fail()
                self.after(0, lambda: self._status.set(
                    f"Done — {ok} encrypted, {fail} failed"))
                self.after(0, lambda: self._set_progress(1))
                self.after(0, self._refresh_history)

            threading.Thread(target=run, daemon=True).start()

        _button(pad, "🔒  Encrypt", do_encrypt, bg=ACCENT).pack(
            anchor="w", pady=8)

    def _build_decrypt_tab(self):
        t = self._t_dec
        pad = tk.Frame(t, bg=BG, padx=24, pady=16)
        pad.pack(fill="both", expand=True)

        _section(pad, "🔓  Decrypt Files")
        _label(pad,
               "Select an encrypted .enc file (or folder for batch). "
               "Original filename is restored automatically.",
               fg=FG_DIM, font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 12))

        mode_var = tk.StringVar(value="single")
        mf = tk.Frame(pad, bg=BG)
        mf.pack(anchor="w", pady=4)
        for val, lbl in [("single", "Single File"), ("batch", "Batch (folder)")]:
            tk.Radiobutton(mf, text=lbl, variable=mode_var, value=val,
                           bg=BG, fg=FG, selectcolor=SURFACE2,
                           activebackground=BG,
                           font=("Segoe UI", 10)).pack(side="left", padx=8)

        src_var = self._file_row(pad, "Encrypted file:")
        dst_var = self._file_row(pad, "Output folder:", is_dir=True)
        pw_var  = self._password_row(pad, "Password:")

        status = tk.Label(pad, text="", bg=BG, fg=DANGER,
                          font=("Segoe UI", 9))
        status.pack(anchor="w", pady=4)

        dec_tree = self._result_table(pad)

        def do_decrypt():
            src  = src_var.get().strip()
            dst  = dst_var.get().strip()
            pw   = pw_var.get()
            mode = mode_var.get()

            if not src or not dst:
                status.config(text="Please fill in source and output folder.")
                return
            if not pw:
                status.config(text="Password is required.")
                return

            status.config(text="")
            for row in dec_tree.get_children():
                dec_tree.delete(row)
            self._status.set("Decrypting…")
            self._set_progress(0)

            def run():
                if mode == "batch" and os.path.isdir(src):
                    paths = [os.path.join(src, f)
                             for f in os.listdir(src)
                             if f.endswith(ENC_EXT) and
                             os.path.isfile(os.path.join(src, f))]
                else:
                    paths = [src]

                results = self._crypto.batch_decrypt(
                    paths, dst, pw,
                    on_item_done=lambda j: self.after(
                        0, lambda jj=j: self._add_result_row(dec_tree, jj)))

                self._db.log_batch(results)
                for node in results:
                    self._history.push(node.to_dict())

                ok = results.count_success()
                fail = results.count_fail()
                self.after(0, lambda: self._status.set(
                    f"Done — {ok} decrypted, {fail} failed"))
                self.after(0, lambda: self._set_progress(1))
                self.after(0, self._refresh_history)

            threading.Thread(target=run, daemon=True).start()

        _button(pad, "🔓  Decrypt", do_decrypt, bg=ACCENT2).pack(
            anchor="w", pady=8)

    def _build_shred_tab(self):
        t = self._t_shr
        pad = tk.Frame(t, bg=BG, padx=24, pady=16)
        pad.pack(fill="both", expand=True)

        _section(pad, "🗑  Secure File Shredder")
        _label(pad,
               "Overwrites file contents before deletion so recovery tools "
               "cannot retrieve the data.",
               fg=FG_DIM, font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 12))

   
        list_frame = tk.Frame(pad, bg=SURFACE, padx=8, pady=8)
        list_frame.pack(fill="x", pady=4)

        self._shred_listbox = tk.Listbox(
            list_frame, bg=SURFACE2, fg=FG, selectbackground=ACCENT,
            font=("Consolas", 9), height=8, relief="flat",
            selectmode="extended")
        self._shred_listbox.pack(side="left", fill="both", expand=True)
        sb = tk.Scrollbar(list_frame, command=self._shred_listbox.yview)
        self._shred_listbox.config(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")

        btn_row = tk.Frame(pad, bg=BG)
        btn_row.pack(fill="x", pady=4)

        def add_files():
            files = filedialog.askopenfilenames()
            for f in files:
                self._shred_listbox.insert("end", f)

        def remove_selected():
            for i in reversed(self._shred_listbox.curselection()):
                self._shred_listbox.delete(i)

        _button(btn_row, "Add Files", add_files,
                bg=SURFACE2, fg=FG,
                font=("Segoe UI", 9)).pack(side="left", padx=4)
        _button(btn_row, "Remove Selected", remove_selected,
                bg=SURFACE2, fg=FG,
                font=("Segoe UI", 9)).pack(side="left", padx=4)

        # Passes selector
        pr = tk.Frame(pad, bg=BG)
        pr.pack(anchor="w", pady=8)
        _label(pr, "Overwrite passes:", bg=BG).pack(side="left")
        passes_var = tk.IntVar(value=3)
        tk.Spinbox(pr, from_=1, to=7, textvariable=passes_var,
                   width=4, bg=SURFACE2, fg=FG, buttonbackground=SURFACE,
                   relief="flat", font=("Segoe UI", 10)).pack(
            side="left", padx=8)
        _label(pr,
               "(3 = DoD 5220.22-M standard)",
               fg=FG_DIM, font=("Segoe UI", 9), bg=BG).pack(side="left")

        shred_status = tk.Label(pad, text="", bg=BG,
                                font=("Segoe UI", 9))
        shred_status.pack(anchor="w", pady=4)

        shred_tree = self._result_table(pad)

        def do_shred():
            files = list(self._shred_listbox.get(0, "end"))
            if not files:
                shred_status.config(text="Add files to shred first.", fg=WARN)
                return
            if not messagebox.askyesno(
                    "⚠ Confirm Shred",
                    f"You are about to PERMANENTLY delete {len(files)} file(s).\n\n"
                    "This CANNOT be undone. Continue?"):
                return

            shred_status.config(text="")
            for row in shred_tree.get_children():
                shred_tree.delete(row)
            passes = passes_var.get()
            self._status.set("Shredding…")

            def run():
                results = JobResultList()
                for path in files:
                    size = os.path.getsize(path) if os.path.isfile(path) else 0
                    ok, msg = self._crypto.shred_file(path, passes=passes)
                    results.append(path, "", "shred", ok, msg, size)
                    job = results.to_list()[-1]
                    self.after(0, lambda jj=job: self._add_result_row(
                        shred_tree, jj))

                self._db.log_batch(results)
                ok_n = results.count_success()
                fail_n = results.count_fail()
                self.after(0, lambda: self._shred_listbox.delete(0, "end"))
                self.after(0, lambda: self._status.set(
                    f"Shredded {ok_n} file(s). {fail_n} failed."))
                self.after(0, self._refresh_history)

            threading.Thread(target=run, daemon=True).start()

        _button(pad, "🗑  Shred Files", do_shred, bg=DANGER).pack(
            anchor="w", pady=8)

    def _build_history_tab(self):
        t = self._t_hist
        pad = tk.Frame(t, bg=BG, padx=16, pady=12)
        pad.pack(fill="both", expand=True)

        _section(pad, "  Operation History")

        ctrl = tk.Frame(pad, bg=BG)
        ctrl.pack(fill="x", pady=4)
        _button(ctrl, "↺  Refresh", self._refresh_history,
                bg=SURFACE2, fg=FG, font=("Segoe UI", 9)).pack(side="left", padx=4)
        _button(ctrl, "Export CSV",
                lambda: self._export_hist_csv(),
                bg=ACCENT2, font=("Segoe UI", 9)).pack(side="left", padx=4)
        _button(ctrl, "🗑  Clear History",
                lambda: self._clear_hist(),
                bg=DANGER, font=("Segoe UI", 9)).pack(side="right", padx=4)

        cols = ("ts", "op", "file", "size", "result", "message")
        self._hist_tree = ttk.Treeview(pad, columns=cols,
                                       show="headings", height=20)
        self._hist_tree.heading("ts",      text="Time")
        self._hist_tree.heading("op",      text="Operation")
        self._hist_tree.heading("file",    text="File")
        self._hist_tree.heading("size",    text="Size")
        self._hist_tree.heading("result",  text="Result")
        self._hist_tree.heading("message", text="Output / Message")
        self._hist_tree.column("ts",      width=140, stretch=False)
        self._hist_tree.column("op",      width=80,  stretch=False)
        self._hist_tree.column("file",    width=200, stretch=False)
        self._hist_tree.column("size",    width=80,  stretch=False)
        self._hist_tree.column("result",  width=60,  stretch=False)
        self._hist_tree.column("message", width=300)
        self._hist_tree.tag_configure("ok",   foreground=ACCENT2)
        self._hist_tree.tag_configure("fail", foreground=DANGER)
        vsb = ttk.Scrollbar(pad, orient="vertical",
                            command=self._hist_tree.yview)
        self._hist_tree.configure(yscrollcommand=vsb.set)
        self._hist_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self._refresh_history()

    def _refresh_history(self):
        for row in self._hist_tree.get_children():
            self._hist_tree.delete(row)
        for r in self._db.load_history():
            tag  = "ok" if r["success"] else "fail"
            icon = "✔" if r["success"] else "✘"
            self._hist_tree.insert("", "end",
                values=(r["timestamp"],
                        r["operation"].capitalize(),
                        os.path.basename(r["src_path"]),
                        human_size(r["file_size"]),
                        icon,
                        r.get("message", "")),
                tags=(tag,))

    def _export_hist_csv(self):
        fp = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if fp:
            self._db.export_csv(fp)
            messagebox.showinfo("Exported", f"History saved to:\n{fp}")

    def _clear_hist(self):
        if messagebox.askyesno("Clear History",
                               "Delete all operation history?"):
            self._db.clear()
            self._refresh_history()

    def _build_about_tab(self):
        t = self._t_info
        pad = tk.Frame(t, bg=BG, padx=28, pady=20)
        pad.pack(fill="both", expand=True)

        _section(pad, "ℹ  About This Tool")

        info = [
            ("Encryption Algorithm",
             "AES-256-GCM (Advanced Encryption Standard, 256-bit key, "
             "Galois/Counter Mode)"),
            ("Key Derivation",
             "PBKDF2-HMAC-SHA256  |  390,000 iterations  |  32-byte random salt per file"),
            ("Nonce",
             "12-byte random nonce per encryption — same file encrypted twice "
             "produces completely different output"),
            ("Authentication",
             "GCM produces a 16-byte authentication tag — any tampering or "
             "corruption is detected on decrypt"),
            ("File Format",
             "Header (316 B): MAGIC + SALT + NONCE + ORIG_SIZE + ORIG_NAME  "
             "followed by ciphertext"),
            ("Secure Shred",
             "Overwrites with 0xFF, 0x00, random bytes (repeated N passes) "
             "before deletion — makes recovery significantly harder"),
            ("Password Tips",
             "Use 12+ characters, mix uppercase, numbers and symbols. "
             "Never reuse passwords across files."),
        ]

        for title, body in info:
            f = tk.Frame(pad, bg=SURFACE, padx=14, pady=10)
            f.pack(fill="x", pady=4)
            tk.Label(f, text=title, bg=SURFACE, fg=ACCENT,
                     font=("Segoe UI", 10, "bold"),
                     anchor="w").pack(fill="x")
            tk.Label(f, text=body, bg=SURFACE, fg=FG_DIM,
                     font=("Segoe UI", 9),
                     anchor="w", wraplength=700,
                     justify="left").pack(fill="x")


if __name__ == "__main__":
    FileEncryptionApp().mainloop()

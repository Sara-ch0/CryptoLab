# gui/interface.py  — PART 1/3: Imports, constants, utilities, Dashboard, TP1
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
from queue import Queue, Empty

from classique.logic import ClassicalLogic
from symetrique.logic import SymmetricLogic
from asymetrique.logic import AsymmetricLogic
from hachage.logic import HashingLogic
from signatures.logic import SignatureLogic
from application.logic import SecureChatServer, SecureChatClient, PaillierVoting, UDPEncryptedDemo

# ── Palette ──────────────────────────────────────────────────────────────────
BG     = "#0d0f14"
PANEL  = "#12151f"
CARD   = "#1a1e2a"
BORDER = "#252b3b"
ACCENT = "#00d4aa"
ACCENT2= "#4f8ef7"
WARN   = "#f7994f"
ERR    = "#f74f4f"
FG     = "#e8ecf4"
FG2    = "#8b95aa"
FONT   = "Consolas"

# ── Style helpers ─────────────────────────────────────────────────────────────
def _btn(parent, text, cmd, color=ACCENT, **kw):
    b = tk.Button(parent, text=text, command=cmd,
                  bg=color, fg=BG, font=(FONT, 9, "bold"),
                  relief="flat", bd=0, padx=14, pady=6, cursor="hand2", **kw)
    b.bind("<Enter>", lambda e: b.config(bg=_lighten(color)))
    b.bind("<Leave>", lambda e: b.config(bg=color))
    return b

def _lighten(hex_color):
    r = min(255, int(hex_color[1:3], 16) + 30)
    g = min(255, int(hex_color[3:5], 16) + 30)
    b = min(255, int(hex_color[5:7], 16) + 30)
    return f"#{r:02x}{g:02x}{b:02x}"

def _label(parent, text, size=10, color=FG, bold=False, **kw):
    return tk.Label(parent, text=text, fg=color, bg=parent["bg"],
                    font=(FONT, size, "bold" if bold else "normal"), **kw)

def _entry(parent, placeholder="", width=50):
    e = tk.Entry(parent, bg=BORDER, fg=FG, insertbackground=ACCENT,
                 font=(FONT, 10), relief="flat", bd=6, width=width)
    e.insert(0, placeholder)
    return e

def _separator(parent):
    tk.Frame(parent, bg=BORDER, height=1).pack(fill="x", padx=20, pady=8)

def _card(parent, **kw):
    return tk.Frame(parent, bg=CARD, highlightbackground=BORDER,
                    highlightthickness=1, **kw)

def _make_scrollable(parent):
    """Returns (canvas, inner_frame) — pack canvas into parent."""
    canvas = tk.Canvas(parent, bg=BG, bd=0, highlightthickness=0)
    vsb = tk.Scrollbar(parent, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=vsb.set)
    vsb.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)
    inner = tk.Frame(canvas, bg=BG)
    win_id = canvas.create_window((0, 0), window=inner, anchor="nw")
    def _on_configure(e):
        canvas.configure(scrollregion=canvas.bbox("all"))
        canvas.itemconfig(win_id, width=canvas.winfo_width())
    inner.bind("<Configure>", _on_configure)
    canvas.bind("<Configure>", lambda e: canvas.itemconfig(win_id, width=e.width))
    canvas.bind_all("<MouseWheel>",
                    lambda e: canvas.yview_scroll(int(-1*(e.delta/120)), "units"))
    return canvas, inner

def _log_area(parent):
    _label(parent, "▶  RÉSULTATS D'EXÉCUTION", size=8, color=FG2, bold=True).pack(
        anchor="w", padx=20, pady=(8, 2))
    log = scrolledtext.ScrolledText(parent, height=9, bg="#080b10", fg=ACCENT,
                                    font=(FONT, 9), bd=0, relief="flat",
                                    insertbackground=ACCENT)
    log.pack(fill="x", padx=20, pady=(0, 16))
    frame = tk.Frame(parent, bg=BG)
    frame.pack(fill="x", padx=20, pady=(0, 8))
    def _copy():
        parent.winfo_toplevel().clipboard_clear()
        parent.winfo_toplevel().clipboard_append(log.get("1.0", "end"))
    def _clear():
        log.delete("1.0", "end")
    _btn(frame, "⎘ COPIER", _copy, color=BORDER).pack(side="left", padx=4)
    _btn(frame, "✕ EFFACER", _clear, color=BORDER).pack(side="left", padx=4)
    return log

def _log(widget, text, tag="ok"):
    colors = {"ok": ACCENT, "warn": WARN, "err": ERR, "info": ACCENT2}
    widget.tag_config(tag, foreground=colors.get(tag, FG))
    widget.insert("1.0", text + "\n", tag)

def _notebook(parent):
    style = ttk.Style()
    style.theme_use("clam")
    style.configure("Dark.TNotebook", background=BG, borderwidth=0)
    style.configure("Dark.TNotebook.Tab", background=PANEL, foreground=FG2,
                    padding=[12, 6], font=(FONT, 9))
    style.map("Dark.TNotebook.Tab",
              background=[("selected", CARD)],
              foreground=[("selected", ACCENT)])
    nb = ttk.Notebook(parent, style="Dark.TNotebook")
    return nb


# =============================================================================
# DASHBOARD
# =============================================================================
class Dashboard(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG)
        _, inner = _make_scrollable(self)

        _label(inner, "◈  CRYPTOLAB PRO  v4.0", size=22, color=ACCENT, bold=True
               ).pack(pady=(40, 4))
        _label(inner, "Laboratoire de Cryptographie Appliquée", size=11, color=FG2
               ).pack(pady=(0, 30))

        modules = [
            ("TP 1", "Chiffrement Classique",   "César · Vigenère · Hill 2×2 · Hill 3×3 · Affine · OTP"),
            ("TP 2", "Symétrique",               "AES-128/192/256 · 3DES · DES · RC4 · Benchmark Finalistes"),
            ("TP 3", "Asymétrique",              "RSA-OAEP · Diffie-Hellman · ElGamal · ECDH"),
            ("TP 4", "Hachage & HMAC",           "MD5 · SHA-1/256/512 · SHA3-256 · BLAKE2b · HMAC"),
            ("TP 5", "Signatures Numériques",    "RSA-PSS · RSA-PKCS1v15 · DSA · ECDSA · ElGamal Sig"),
            ("TP 6", "Application Sécurisée",    "Chat TCP (RSA→AES) · Vote Homomorphe Paillier · UDP Chiffré"),
        ]
        grid = tk.Frame(inner, bg=BG)
        grid.pack(fill="x", padx=40, pady=10)
        for i, (tp, title, desc) in enumerate(modules):
            card = _card(grid)
            card.grid(row=i//2, column=i%2, padx=10, pady=10, sticky="nsew")
            grid.columnconfigure(i%2, weight=1)
            tk.Frame(card, bg=ACCENT, width=3).pack(side="left", fill="y")
            info = tk.Frame(card, bg=CARD)
            info.pack(side="left", fill="both", expand=True, padx=14, pady=12)
            _label(info, f"{tp} — {title}", size=10, color=FG, bold=True).pack(anchor="w")
            _label(info, desc, size=8, color=FG2).pack(anchor="w", pady=(2, 0))

        _separator(inner)
        status = _card(inner)
        status.pack(fill="x", padx=40, pady=10)
        _label(status, "✅  Tous les modules chargés — Statut : Prêt",
               size=10, color=ACCENT).pack(pady=14)


# =============================================================================
# TP 1 — CHIFFREMENT CLASSIQUE
# =============================================================================
class ClassicalPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG)
        _label(self, "TP 1  —  CHIFFREMENT CLASSIQUE", size=14, color=ACCENT, bold=True
               ).pack(pady=(16, 4))

        nb = _notebook(self)
        nb.pack(fill="both", expand=True, padx=20, pady=4)

        self._log = None   # set after tabs

        # Tabs
        self._build_caesar(nb)
        self._build_vigenere(nb)
        self._build_affine(nb)
        self._build_hill2(nb)
        self._build_hill3(nb)
        self._build_otp(nb)

        self._log = _log_area(self)

    def _tab(self, nb, title):
        f = tk.Frame(nb, bg=CARD)
        nb.add(f, text=f"  {title}  ")
        return f

    # ── César ──────────────────────────────────────────────────────────────
    def _build_caesar(self, nb):
        t = self._tab(nb, "CÉSAR")
        _label(t, "Texte :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        e = _entry(t, "BONJOUR MONDE"); e.pack(fill="x", padx=20)
        _label(t, "Décalage (0–25) :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(8,2))
        sk = tk.Scale(t, from_=0, to=25, orient="horizontal",
                      bg=CARD, fg=ACCENT, troughcolor=BORDER,
                      highlightthickness=0, font=(FONT, 9))
        sk.set(3); sk.pack(fill="x", padx=20)
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=10)
        _btn(bf, "⚙ CHIFFRER",   lambda: _log(self._log, f"[César ↑] {ClassicalLogic.caesar(e.get(), sk.get())}")
             ).pack(side="left", padx=6)
        _btn(bf, "⚙ DÉCHIFFRER", lambda: _log(self._log, f"[César ↓] {ClassicalLogic.caesar(e.get(), sk.get(), decrypt=True)}")
             ).pack(side="left", padx=6)

    # ── Vigenère ────────────────────────────────────────────────────────────
    def _build_vigenere(self, nb):
        t = self._tab(nb, "VIGENÈRE")
        _label(t, "Texte :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        et = _entry(t, "Bonjour le monde !"); et.pack(fill="x", padx=20)
        _label(t, "Clé :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(8,2))
        ek = _entry(t, "SECRET"); ek.pack(fill="x", padx=20)
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=10)
        _btn(bf, "⚙ CHIFFRER",   lambda: _log(self._log, f"[Vigenère ↑] {ClassicalLogic.vigenere(et.get(), ek.get())}")
             ).pack(side="left", padx=6)
        _btn(bf, "⚙ DÉCHIFFRER", lambda: _log(self._log, f"[Vigenère ↓] {ClassicalLogic.vigenere(et.get(), ek.get(), decrypt=True)}")
             ).pack(side="left", padx=6)

    # ── Affine ──────────────────────────────────────────────────────────────
    def _build_affine(self, nb):
        t = self._tab(nb, "AFFINE")
        _label(t, "Texte :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        et = _entry(t, "CRYPTOGRAPHIE"); et.pack(fill="x", padx=20)
        row = tk.Frame(t, bg=CARD); row.pack(pady=8)
        _label(row, "a =", size=9, color=FG2).pack(side="left", padx=(20,4))
        ea = _entry(row, "7", width=5); ea.pack(side="left")
        _label(row, "  b =", size=9, color=FG2).pack(side="left", padx=4)
        eb = _entry(row, "3", width=5); eb.pack(side="left")
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=8)
        def _aff(dec=False):
            try:
                res = ClassicalLogic.affine(et.get(), int(ea.get()), int(eb.get()), dec)
                _log(self._log, f"[Affine {'↓' if dec else '↑'}] {res}")
            except ValueError:
                _log(self._log, "Erreur : a et b doivent être des entiers.", "err")
        _btn(bf, "⚙ CHIFFRER",   lambda: _aff(False)).pack(side="left", padx=6)
        _btn(bf, "⚙ DÉCHIFFRER", lambda: _aff(True)).pack(side="left", padx=6)

    # ── Hill 2×2 ────────────────────────────────────────────────────────────
    def _build_hill2(self, nb):
        t = self._tab(nb, "HILL 2×2")
        _label(t, "Texte :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        et = _entry(t, "HILL"); et.pack(fill="x", padx=20)
        _label(t, "Matrice clé 2×2 :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(8,2))
        gf = tk.Frame(t, bg=CARD); gf.pack()
        entries = []
        for r in range(2):
            for c in range(2):
                e = tk.Entry(gf, width=5, bg=BORDER, fg=FG, font=(FONT,10),
                             justify="center", relief="flat", bd=4)
                e.insert(0, ["3","3","2","5"][r*2+c])
                e.grid(row=r, column=c, padx=3, pady=3)
                entries.append(e)
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=8)
        def _hill2(dec=False):
            try:
                mat = [int(e.get()) for e in entries]
                res = ClassicalLogic.hill_2x2(et.get(), mat, dec)
                _log(self._log, f"[Hill 2×2 {'↓' if dec else '↑'}] {res}",
                     "err" if "Erreur" in res else "ok")
            except Exception as ex:
                _log(self._log, f"Erreur : {ex}", "err")
        _btn(bf, "⚙ CHIFFRER",   lambda: _hill2(False)).pack(side="left", padx=6)
        _btn(bf, "⚙ DÉCHIFFRER", lambda: _hill2(True)).pack(side="left", padx=6)

    # ── Hill 3×3 ────────────────────────────────────────────────────────────
    def _build_hill3(self, nb):
        t = self._tab(nb, "HILL 3×3")
        _label(t, "Texte :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        et = _entry(t, "CRYPTOGRAPHIE"); et.pack(fill="x", padx=20)
        _label(t, "Matrice clé 3×3 (doit être inversible mod 26) :",
               size=9, color=FG2).pack(anchor="w", padx=20, pady=(8,2))
        gf = tk.Frame(t, bg=CARD); gf.pack()
        default = ["6","24","1","13","16","10","20","17","15"]
        entries = []
        for r in range(3):
            for c in range(3):
                e = tk.Entry(gf, width=5, bg=BORDER, fg=FG, font=(FONT,10),
                             justify="center", relief="flat", bd=4)
                e.insert(0, default[r*3+c])
                e.grid(row=r, column=c, padx=3, pady=3)
                entries.append(e)
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=8)
        def _hill3(dec=False):
            try:
                mat = [int(e.get()) for e in entries]
                res = ClassicalLogic.hill_3x3(et.get(), mat, dec)
                _log(self._log, f"[Hill 3×3 {'↓' if dec else '↑'}] {res}",
                     "err" if "Erreur" in res else "ok")
            except Exception as ex:
                _log(self._log, f"Erreur : {ex}", "err")
        _btn(bf, "⚙ CHIFFRER",   lambda: _hill3(False)).pack(side="left", padx=6)
        _btn(bf, "⚙ DÉCHIFFRER", lambda: _hill3(True)).pack(side="left", padx=6)

    # ── OTP ─────────────────────────────────────────────────────────────────
    def _build_otp(self, nb):
        t = self._tab(nb, "OTP / VERNAM")
        _label(t, "Message :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        em = _entry(t, "Message secret OTP"); em.pack(fill="x", padx=20)
        _label(t, "Clé (Base64, laisser vide pour auto-générer) :",
               size=9, color=FG2).pack(anchor="w", padx=20, pady=(8,2))
        ek = _entry(t, ""); ek.pack(fill="x", padx=20)
        self._otp_ct  = tk.StringVar()
        self._otp_key = tk.StringVar()
        _label(t, "Texte chiffré (Base64) :", size=9, color=FG2
               ).pack(anchor="w", padx=20, pady=(8,2))
        ect = tk.Entry(t, textvariable=self._otp_ct, bg=BORDER, fg=WARN,
                       font=(FONT,9), relief="flat", bd=4, state="readonly", width=60)
        ect.pack(fill="x", padx=20)
        _label(t, "Clé générée (Base64) :", size=9, color=FG2
               ).pack(anchor="w", padx=20, pady=(4,2))
        eky = tk.Entry(t, textvariable=self._otp_key, bg=BORDER, fg=ACCENT2,
                       font=(FONT,9), relief="flat", bd=4, state="readonly", width=60)
        eky.pack(fill="x", padx=20)
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=10)
        def _enc():
            key_b64 = ek.get().strip() or None
            key_bytes = None
            if key_b64:
                import base64 as _b64
                try: key_bytes = _b64.b64decode(key_b64)
                except Exception: _log(self._log, "Clé Base64 invalide.", "err"); return
            ct, key_out = ClassicalLogic.otp_encrypt(em.get(), key_bytes)
            self._otp_ct.set(ct); self._otp_key.set(key_out)
            _log(self._log, f"[OTP ↑] CT={ct[:40]}...")
        def _dec():
            ct_b64 = self._otp_ct.get()
            ky_b64 = self._otp_key.get() or ek.get().strip()
            if not ct_b64 or not ky_b64:
                _log(self._log, "Chiffrez d'abord ou entrez CT+clé.", "warn"); return
            res = ClassicalLogic.otp_decrypt(ct_b64, ky_b64)
            _log(self._log, f"[OTP ↓] {res}")
        _btn(bf, "⚙ CHIFFRER",   _enc).pack(side="left", padx=6)
        _btn(bf, "⚙ DÉCHIFFRER", _dec, color=ACCENT2).pack(side="left", padx=6)


# =============================================================================
# TP 2 — SYMÉTRIQUE
# =============================================================================
class SymmetricPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG)
        _label(self, "TP 2  —  CRYPTOGRAPHIE SYMÉTRIQUE", size=14, color=ACCENT, bold=True
               ).pack(pady=(16, 4))
        nb = _notebook(self)
        nb.pack(fill="both", expand=True, padx=20, pady=4)
        self._log = None
        self._build_aes(nb)
        self._build_3des(nb)
        self._build_des(nb)
        self._build_rc4(nb)
        self._build_bench(nb)
        self._log = _log_area(self)

    def _tab(self, nb, title):
        f = tk.Frame(nb, bg=CARD); nb.add(f, text=f"  {title}  "); return f

    def _build_aes(self, nb):
        t = self._tab(nb, "AES")
        _label(t, "Texte clair :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        et = _entry(t, "Message à chiffrer avec AES"); et.pack(fill="x", padx=20)
        row = tk.Frame(t, bg=CARD); row.pack(pady=8)
        _label(row, "Mode :", size=9, color=FG2).pack(side="left", padx=(20,4))
        mode_var = tk.StringVar(value="CBC")
        for m in ["CBC","ECB","CTR"]:
            tk.Radiobutton(row, text=m, variable=mode_var, value=m,
                           bg=CARD, fg=FG, selectcolor=BORDER,
                           activebackground=CARD, font=(FONT,9)).pack(side="left", padx=6)
        _label(row, "  Taille clé :", size=9, color=FG2).pack(side="left", padx=4)
        ks_var = tk.StringVar(value="256")
        for ks in ["128","192","256"]:
            tk.Radiobutton(row, text=f"{ks}b", variable=ks_var, value=ks,
                           bg=CARD, fg=FG, selectcolor=BORDER,
                           activebackground=CARD, font=(FONT,9)).pack(side="left", padx=4)
        self._aes_result = {}
        def _enc():
            res = SymmetricLogic.aes_run(et.get(), mode_var.get(), int(ks_var.get()))
            self._aes_result = res
            _log(self._log, f"[AES-{ks_var.get()} {mode_var.get()} ↑]\n  CT : {res['ciphertext'][:64]}...\n  Key: {res['key'][:32]}...\n  IV : {res['iv'][:32]}")
        def _dec():
            r = self._aes_result
            if not r:
                _log(self._log, "Chiffrez d'abord.", "warn"); return
            try:
                pt = SymmetricLogic.aes_decrypt(r['ciphertext'], r['key'], r['iv'], mode_var.get())
                _log(self._log, f"[AES ↓] {pt}")
            except Exception as ex:
                _log(self._log, f"Erreur déchiffrement : {ex}", "err")
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=8)
        _btn(bf, "⚙ CHIFFRER",   _enc).pack(side="left", padx=6)
        _btn(bf, "⚙ DÉCHIFFRER", _dec, color=ACCENT2).pack(side="left", padx=6)

    def _build_3des(self, nb):
        t = self._tab(nb, "3DES")
        _label(t, "Texte clair :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        et = _entry(t, "Triple-DES message"); et.pack(fill="x", padx=20)
        row = tk.Frame(t, bg=CARD); row.pack(pady=8)
        _label(row, "Mode :", size=9, color=FG2).pack(side="left", padx=(20,4))
        mv = tk.StringVar(value="CBC")
        for m in ["CBC","ECB"]:
            tk.Radiobutton(row, text=m, variable=mv, value=m, bg=CARD, fg=FG,
                           selectcolor=BORDER, activebackground=CARD,
                           font=(FONT,9)).pack(side="left", padx=6)
        def _enc():
            res = SymmetricLogic.triple_des_run(et.get(), mv.get())
            _log(self._log, f"[3DES-{mv.get()} ↑]\n  CT : {res['ciphertext'][:64]}...\n  Key: {res['key'][:32]}...")
        _btn(t, "⚙ CHIFFRER 3DES", _enc).pack(pady=8)

    def _build_des(self, nb):
        t = self._tab(nb, "DES")
        _label(t, "Texte clair :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        et = _entry(t, "Message DES"); et.pack(fill="x", padx=20)
        row = tk.Frame(t, bg=CARD); row.pack(pady=8)
        mv = tk.StringVar(value="ECB")
        for m in ["ECB","CBC"]:
            tk.Radiobutton(row, text=m, variable=mv, value=m, bg=CARD, fg=FG,
                           selectcolor=BORDER, activebackground=CARD,
                           font=(FONT,9)).pack(side="left", padx=6)
        def _enc():
            res = SymmetricLogic.des_run(et.get(), mv.get())
            _log(self._log, f"[DES-{mv.get()} ↑]\n  CT : {res['ciphertext']}\n  Key: {res['key']}")
        _btn(t, "⚙ CHIFFRER DES", _enc).pack(pady=8)

    def _build_rc4(self, nb):
        t = self._tab(nb, "RC4")
        _label(t, "Texte clair :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        et = _entry(t, "Message RC4"); et.pack(fill="x", padx=20)
        _label(t, "Clé :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(8,2))
        ek = _entry(t, "clesecrete"); ek.pack(fill="x", padx=20)
        def _enc():
            ct = SymmetricLogic.rc4_run(et.get(), ek.get())
            _log(self._log, f"[RC4 ↑] {ct}")
        _btn(t, "⚙ CHIFFRER RC4", _enc).pack(pady=12)

    def _build_bench(self, nb):
        t = self._tab(nb, "BENCHMARK")
        _label(t, "Benchmark AES Finalistes (100 itérations)",
               size=10, color=FG, bold=True).pack(pady=(14,4))
        _label(t, "Compare Rijndael, Twofish, Serpent sur votre machine.",
               size=9, color=FG2).pack()
        et = _entry(t, "Texte de test pour le benchmark"); et.pack(fill="x", padx=20, pady=8)
        def _run():
            _log(self._log, "[Benchmark] Démarrage...", "info")
            def _worker():
                try:
                    results = SymmetricLogic.aes_finalists_benchmark(et.get(), 100)
                    lines = ["[Benchmark AES Finalistes]"]
                    for r in results:
                        t_str = f"{r['time_ms']:.3f} ms" if r['time_ms'] else "N/A"
                        lines.append(f"  {r['name']:<20} {t_str:<14} {r['status']}")
                    _log(self._log, "\n".join(lines), "ok")
                except Exception as ex:
                    _log(self._log, f"Erreur benchmark : {ex}", "err")
            threading.Thread(target=_worker, daemon=True).start()
        _btn(t, "▶ LANCER LE BENCHMARK", _run, color=WARN).pack(pady=8)


# =============================================================================
# TP 3 — ASYMÉTRIQUE
# =============================================================================
class AsymmetricPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG)
        _label(self, "TP 3  —  CRYPTOGRAPHIE ASYMÉTRIQUE", size=14, color=ACCENT, bold=True
               ).pack(pady=(16, 4))
        nb = _notebook(self)
        nb.pack(fill="both", expand=True, padx=20, pady=4)
        self._log = None
        self._rsa_priv = None; self._rsa_pub = None
        self._eg_params = None
        self._build_rsa(nb)
        self._build_dh(nb)
        self._build_elgamal(nb)
        self._build_ecdh(nb)
        self._log = _log_area(self)

    def _tab(self, nb, title):
        f = tk.Frame(nb, bg=CARD); nb.add(f, text=f"  {title}  "); return f

    def _build_rsa(self, nb):
        t = self._tab(nb, "RSA-OAEP")
        _label(t, "Étape 1 : Générer les clés RSA-2048", size=9, color=FG2
               ).pack(anchor="w", padx=20, pady=(14,2))
        def _gen():
            def _worker():
                priv_pem, pub_pem = AsymmetricLogic.rsa_full_gen(2048)
                self._rsa_priv = priv_pem; self._rsa_pub = pub_pem
                _log(self._log, f"[RSA] Clés générées (2048 bits)\n  Pub: {pub_pem[:80]}...", "ok")
            threading.Thread(target=_worker, daemon=True).start()
            _log(self._log, "[RSA] Génération en cours...", "info")
        _btn(t, "⚙ GÉNÉRER PAIRE RSA-2048", _gen).pack(padx=20, anchor="w", pady=4)
        _separator(t)
        _label(t, "Message à chiffrer :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(8,2))
        em = _entry(t, "Message confidentiel RSA"); em.pack(fill="x", padx=20)
        self._rsa_ct = None
        def _enc():
            if not self._rsa_pub:
                _log(self._log, "Générez d'abord les clés.", "warn"); return
            ct = AsymmetricLogic.rsa_encrypt(em.get(), self._rsa_pub)
            self._rsa_ct = ct
            _log(self._log, f"[RSA ↑] {ct[:80]}...")
        def _dec():
            if not self._rsa_ct or not self._rsa_priv:
                _log(self._log, "Chiffrez d'abord.", "warn"); return
            try:
                pt = AsymmetricLogic.rsa_decrypt(self._rsa_ct, self._rsa_priv)
                _log(self._log, f"[RSA ↓] {pt}")
            except Exception as ex:
                _log(self._log, f"Erreur : {ex}", "err")
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=8)
        _btn(bf, "⚙ CHIFFRER",   _enc).pack(side="left", padx=6)
        _btn(bf, "⚙ DÉCHIFFRER", _dec, color=ACCENT2).pack(side="left", padx=6)

    def _build_dh(self, nb):
        t = self._tab(nb, "DIFFIE-HELLMAN")
        _label(t, "Simulation Diffie-Hellman (paramètres auto-générés)",
               size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,4))
        def _run():
            _log(self._log, "[DH] Génération...", "info")
            def _worker():
                p, g, a, b = AsymmetricLogic.dh_generate_params(64)
                A, B, sA, sB = AsymmetricLogic.dh_exchange(p, g, a, b)
                _log(self._log,
                     f"[DH] p={p}  g={g}\n"
                     f"  Alice priv={a}  pub A={A}\n"
                     f"  Bob   priv={b}  pub B={B}\n"
                     f"  Secret Alice={sA}\n"
                     f"  Secret Bob  ={sB}\n"
                     f"  Identiques : {'✅' if sA==sB else '❌'}")
            threading.Thread(target=_worker, daemon=True).start()
        _btn(t, "▶ SIMULER ÉCHANGE DH", _run).pack(padx=20, pady=12, anchor="w")

    def _build_elgamal(self, nb):
        t = self._tab(nb, "ELGAMAL")
        _label(t, "Message (entier 2–999) :", size=9, color=FG2
               ).pack(anchor="w", padx=20, pady=(14,2))
        em = _entry(t, "42"); em.pack(fill="x", padx=20)
        def _run():
            try:
                m = int(em.get())
            except ValueError:
                _log(self._log, "Entrez un entier valide.", "err"); return
            _log(self._log, "[ElGamal] Calcul...", "info")
            def _worker():
                res = AsymmetricLogic.elgamal_full_demo(m)
                _log(self._log,
                     f"[ElGamal]\n"
                     f"  p={res['p']}  g={res['g']}\n"
                     f"  y_pub={res['y_pub']}  x_priv={res['x_priv']}\n"
                     f"  m_original={res['original_m']}\n"
                     f"  C1={res['c1']}  C2={res['c2']}\n"
                     f"  Déchiffré={res['recovered_m']}\n"
                     f"  Succès : {'✅' if res['success'] else '❌'}")
            threading.Thread(target=_worker, daemon=True).start()
        _btn(t, "▶ DÉMO ELGAMAL COMPLÈTE", _run).pack(padx=20, pady=12, anchor="w")

    def _build_ecdh(self, nb):
        t = self._tab(nb, "ECDH")
        _label(t, "Échange de clés ECDH (SECP256R1 + HKDF-SHA256)",
               size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,4))
        def _run():
            _log(self._log, "[ECDH] Génération...", "info")
            def _worker():
                res = AsymmetricLogic.ecdh_exchange()
                _log(self._log,
                     f"[ECDH] Clé Alice (dérivée) : {res['alice_derived_key']}\n"
                     f"       Clé Bob   (dérivée) : {res['bob_derived_key']}\n"
                     f"       Identiques          : {'✅' if res['keys_match'] else '❌'}")
            threading.Thread(target=_worker, daemon=True).start()
        _btn(t, "▶ SIMULER ÉCHANGE ECDH", _run).pack(padx=20, pady=12, anchor="w")


# =============================================================================
# TP 4 — HACHAGE
# =============================================================================
class HashingPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG)
        _label(self, "TP 4  —  HACHAGE & HMAC", size=14, color=ACCENT, bold=True
               ).pack(pady=(16, 4))
        nb = _notebook(self)
        nb.pack(fill="both", expand=True, padx=20, pady=4)
        self._log = None
        self._build_hash(nb)
        self._build_hmac(nb)
        self._log = _log_area(self)

    def _tab(self, nb, title):
        f = tk.Frame(nb, bg=CARD); nb.add(f, text=f"  {title}  "); return f

    def _build_hash(self, nb):
        t = self._tab(nb, "HACHAGE")
        _label(t, "Texte à hacher :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        et = _entry(t, "Bonjour le monde"); et.pack(fill="x", padx=20)
        def _all():
            res = HashingLogic.digest_all(et.get())
            lines = ["[Hachage de : " + et.get()[:40] + "]"]
            for name, val in res.items():
                lines.append(f"  {name:<12} {val}")
            _log(self._log, "\n".join(lines))
        _btn(t, "⚙ CALCULER TOUS LES HASHS", _all).pack(padx=20, pady=12, anchor="w")

    def _build_hmac(self, nb):
        t = self._tab(nb, "HMAC")
        _label(t, "Message :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,2))
        em = _entry(t, "Message HMAC"); em.pack(fill="x", padx=20)
        _label(t, "Clé secrète :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(8,2))
        ek = _entry(t, "cle_secrete"); ek.pack(fill="x", padx=20)
        _label(t, "Algorithme :", size=9, color=FG2).pack(anchor="w", padx=20, pady=(8,2))
        algo_var = tk.StringVar(value="SHA-256")
        rf = tk.Frame(t, bg=CARD); rf.pack(anchor="w", padx=20)
        for a in ["MD5", "SHA-256", "SHA-512"]:
            tk.Radiobutton(rf, text=a, variable=algo_var, value=a,
                           bg=CARD, fg=FG, selectcolor=BORDER,
                           activebackground=CARD, font=(FONT,9)).pack(side="left", padx=6)
        def _hmac():
            res = HashingLogic.hmac_run(em.get(), ek.get(), algo_var.get())
            _log(self._log, f"[HMAC-{algo_var.get()}] {res}")
        def _all_hmac():
            res = HashingLogic.hmac_all(em.get(), ek.get())
            lines = ["[HMAC tous algos]"]
            for name, val in res.items():
                lines.append(f"  {name:<12} {val}")
            _log(self._log, "\n".join(lines))
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=8)
        _btn(bf, "⚙ CALCULER HMAC", _hmac).pack(side="left", padx=6)
        _btn(bf, "⚙ TOUS LES HMAC", _all_hmac, color=ACCENT2).pack(side="left", padx=6)


# =============================================================================
# TP 5 — SIGNATURES NUMÉRIQUES
# =============================================================================
class SignaturesPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG)
        _label(self, "TP 5  —  SIGNATURES NUMÉRIQUES", size=14, color=ACCENT, bold=True
               ).pack(pady=(16, 4))
        nb = _notebook(self)
        nb.pack(fill="both", expand=True, padx=20, pady=4)
        self._log = None
        self._state = {}  # stores (sig_hex, pub_key) per algo
        self._build_pss(nb)
        self._build_pkcs(nb)
        self._build_dsa(nb)
        self._build_ecdsa(nb)
        self._build_elgamal(nb)
        self._log = _log_area(self)

    def _tab(self, nb, title):
        f = tk.Frame(nb, bg=CARD); nb.add(f, text=f"  {title}  "); return f

    def _sig_tab(self, nb, title, sign_fn, verify_fn, key_name):
        """Generic sign+verify tab builder."""
        t = self._tab(nb, title)
        _label(t, "Message à signer :", size=9, color=FG2
               ).pack(anchor="w", padx=20, pady=(14,2))
        em = _entry(t, f"Document signé avec {title}"); em.pack(fill="x", padx=20)
        def _sign():
            _log(self._log, f"[{title}] Signature en cours...", "info")
            def _worker():
                try:
                    sig_hex, pub = sign_fn(em.get())
                    self._state[key_name] = (sig_hex, pub)
                    _log(self._log, f"[{title} ✍] Signature (hex, tronquée):\n  {sig_hex[:80]}...")
                except Exception as ex:
                    _log(self._log, f"Erreur signature : {ex}", "err")
            threading.Thread(target=_worker, daemon=True).start()
        def _verify():
            if key_name not in self._state:
                _log(self._log, "Signez d'abord.", "warn"); return
            sig_hex, pub = self._state[key_name]
            try:
                ok = verify_fn(em.get(), sig_hex, pub)
                tag = "ok" if ok else "err"
                _log(self._log, f"[{title} ✓] Vérification : {'✅ VALIDE' if ok else '❌ INVALIDE'}", tag)
            except Exception as ex:
                _log(self._log, f"Erreur vérification : {ex}", "err")
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=10)
        _btn(bf, "✍ SIGNER",   _sign).pack(side="left", padx=6)
        _btn(bf, "✓ VÉRIFIER", _verify, color=ACCENT2).pack(side="left", padx=6)
        return t

    def _build_pss(self, nb):
        self._sig_tab(nb, "RSA-PSS",
                      SignatureLogic.rsa_pss_sign,
                      SignatureLogic.rsa_pss_verify, "pss")

    def _build_pkcs(self, nb):
        self._sig_tab(nb, "RSA-PKCS1v15",
                      SignatureLogic.rsa_pkcs1v15_sign,
                      SignatureLogic.rsa_pkcs1v15_verify, "pkcs")

    def _build_dsa(self, nb):
        self._sig_tab(nb, "DSA",
                      SignatureLogic.dsa_sign,
                      SignatureLogic.dsa_verify, "dsa")

    def _build_ecdsa(self, nb):
        self._sig_tab(nb, "ECDSA",
                      SignatureLogic.ecdsa_sign,
                      SignatureLogic.ecdsa_verify, "ecdsa")

    def _build_elgamal(self, nb):
        t = self._tab(nb, "ELGAMAL SIG")
        _label(t, "Message à signer :", size=9, color=FG2
               ).pack(anchor="w", padx=20, pady=(14,2))
        em = _entry(t, "Document signé ElGamal"); em.pack(fill="x", padx=20)
        self._eg_params = None; self._eg_sig = None
        def _sign():
            _log(self._log, "[ElGamal Sig] Génération clés...", "info")
            def _worker():
                params = SignatureLogic.elgamal_sig_gen(64)
                sig    = SignatureLogic.elgamal_sig_sign(em.get(), params)
                self._eg_params = params; self._eg_sig = sig
                _log(self._log,
                     f"[ElGamal Sig ✍]\n"
                     f"  p={params['p']}  g={params['g']}  y={params['y']}\n"
                     f"  r={sig['r']}  s={sig['s']}")
            threading.Thread(target=_worker, daemon=True).start()
        def _verify():
            if not self._eg_params or not self._eg_sig:
                _log(self._log, "Signez d'abord.", "warn"); return
            ok = SignatureLogic.elgamal_sig_verify(em.get(), self._eg_sig, self._eg_params)
            _log(self._log, f"[ElGamal Sig ✓] {'✅ VALIDE' if ok else '❌ INVALIDE'}",
                 "ok" if ok else "err")
        bf = tk.Frame(t, bg=CARD); bf.pack(pady=10)
        _btn(bf, "✍ SIGNER",   _sign).pack(side="left", padx=6)
        _btn(bf, "✓ VÉRIFIER", _verify, color=ACCENT2).pack(side="left", padx=6)


# =============================================================================
# TP 6 — APPLICATION SÉCURISÉE
# =============================================================================
class ApplicationPage(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent, bg=BG)
        _label(self, "TP 6  —  APPLICATION SÉCURISÉE", size=14, color=ACCENT, bold=True
               ).pack(pady=(16, 4))
        nb = _notebook(self)
        nb.pack(fill="both", expand=True, padx=20, pady=4)
        self._log = None
        self._server = None
        self._client = None
        self._paillier = None
        self._udp_demo = None
        self._build_chat(nb)
        self._build_vote(nb)
        self._build_udp(nb)
        self._build_bluetooth(nb)
        self._log = _log_area(self)

        # Poll log queues every 200ms
        self._q = Queue()
        self._poll()

    def _tab(self, nb, title):
        f = tk.Frame(nb, bg=CARD); nb.add(f, text=f"  {title}  "); return f

    def _poll(self):
        try:
            while True:
                msg = self._q.get_nowait()
                if self._log:
                    _log(self._log, msg, "info")
        except Empty:
            pass
        self.after(200, self._poll)

    # ── Chat TCP Sécurisé ───────────────────────────────────────────────────
    def _build_chat(self, nb):
        t = self._tab(nb, "CHAT TCP SÉCURISÉ")
        _label(t, "Chat chiffré : RSA handshake → AES-CBC messages",
               size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,4))

        row = tk.Frame(t, bg=CARD); row.pack(fill="x", padx=20, pady=4)

        # Serveur
        sf = _card(row); sf.pack(side="left", fill="both", expand=True, padx=(0,6), pady=4)
        _label(sf, "SERVEUR", size=9, color=ACCENT, bold=True).pack(pady=(8,4))
        def _start_server():
            if self._server: return
            self._server = SecureChatServer(log_queue=self._q)
            self._server.start()
            _log(self._log, "[TP6] Serveur démarré sur 127.0.0.1:9999", "info")
        def _server_send():
            if not self._server:
                _log(self._log, "Démarrez le serveur d'abord.", "warn"); return
            self._server.send(srv_msg.get())
        _btn(sf, "▶ DÉMARRER SERVEUR", _start_server, color=ACCENT).pack(pady=4)
        srv_msg = _entry(sf, "Message du serveur", width=30); srv_msg.pack(padx=10, pady=4)
        _btn(sf, "⇒ ENVOYER", _server_send, color=ACCENT2).pack(pady=4)

        # Client
        cf = _card(row); cf.pack(side="left", fill="both", expand=True, padx=(6,0), pady=4)
        _label(cf, "CLIENT", size=9, color=ACCENT2, bold=True).pack(pady=(8,4))
        def _connect_client():
            if self._client: return
            self._client = SecureChatClient(log_queue=self._q)
            self._client.connect()
            _log(self._log, "[TP6] Client en connexion...", "info")
        def _client_send():
            if not self._client:
                _log(self._log, "Connectez le client d'abord.", "warn"); return
            self._client.send(cli_msg.get())
        _btn(cf, "▶ CONNECTER CLIENT", _connect_client, color=ACCENT2).pack(pady=4)
        cli_msg = _entry(cf, "Message du client", width=30); cli_msg.pack(padx=10, pady=4)
        _btn(cf, "⇒ ENVOYER", _client_send, color=ACCENT).pack(pady=4)

        _label(t, "ℹ️  Lancez d'abord le SERVEUR, puis le CLIENT. Les messages sont chiffrés AES-CBC.",
               size=8, color=FG2).pack(pady=6)

    # ── Vote Homomorphe Paillier ─────────────────────────────────────────────
    def _build_vote(self, nb):
        t = self._tab(nb, "VOTE HOMOMORPHE")
        _label(t, "Vote électronique Paillier — addition homomorphe sans déchiffrement individuel",
               size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,4))
        _label(t, "Bulletins (ex: 1 0 1 1 0 — 1=OUI, 0=NON) :", size=9, color=FG2
               ).pack(anchor="w", padx=20, pady=(8,2))
        ev = _entry(t, "1 0 1 1 0 1 0 1"); ev.pack(fill="x", padx=20)
        def _vote():
            try:
                votes = [int(x) for x in ev.get().split() if x in ("0","1")]
                if not votes:
                    _log(self._log, "Entrez des votes valides (0 ou 1).", "warn"); return
            except ValueError:
                _log(self._log, "Valeurs invalides.", "err"); return
            _log(self._log, "[Paillier] Simulation...", "info")
            def _worker():
                self._paillier = PaillierVoting(bits=64)
                res = self._paillier.run_demo(votes)
                lines = [
                    f"[Vote Paillier] {len(votes)} votants",
                    f"  Bulletins    : {res['votes']}",
                    f"  Chiffrés     : {res['encrypted'][0]} ...",
                    f"  Total chiffré: {res['tally_enc']}",
                    f"  ✅ OUI       : {res['total_oui']}",
                    f"  ❌ NON       : {res['total_non']}",
                    f"  Exact        : {'✅' if res['correct'] else '❌'}",
                ]
                _log(self._log, "\n".join(lines), "ok")
            threading.Thread(target=_worker, daemon=True).start()
        _btn(t, "▶ SIMULER LE VOTE", _vote, color=WARN).pack(padx=20, pady=12, anchor="w")

    # ── UDP Chiffré ──────────────────────────────────────────────────────────
    def _build_udp(self, nb):
        t = self._tab(nb, "UDP CHIFFRÉ")
        _label(t, "Envoi de paquets UDP chiffrés AES-CBC en local (127.0.0.1:19999)",
               size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,4))
        _label(t, "Messages à envoyer (un par ligne) :", size=9, color=FG2
               ).pack(anchor="w", padx=20, pady=(8,2))
        ta = scrolledtext.ScrolledText(t, height=4, bg=BORDER, fg=FG, font=(FONT,9),
                                        relief="flat", bd=4)
        ta.insert("1.0", "Paquet sécurisé 1\nPaquet sécurisé 2\nDonnées confidentielles")
        ta.pack(fill="x", padx=20)
        def _send():
            msgs = [l for l in ta.get("1.0","end").splitlines() if l.strip()]
            if not msgs:
                _log(self._log, "Entrez des messages.", "warn"); return
            _log(self._log, "[UDP] Démarrage demo...", "info")
            def _worker():
                demo = UDPEncryptedDemo(log_queue=self._q)
                results = demo.run_demo(msgs)
                if results:
                    _log(self._log, f"[UDP] {len(results)} paquet(s) transmis et déchiffrés ✅", "ok")
                else:
                    _log(self._log, "[UDP] Aucun paquet reçu (timeout).", "warn")
            threading.Thread(target=_worker, daemon=True).start()
        _btn(t, "▶ ENVOYER PAQUETS UDP CHIFFRÉS", _send, color=ACCENT).pack(padx=20, pady=10, anchor="w")

    # ── Bluetooth / Wi-Fi Simulation ─────────────────────────────────────────
    def _build_bluetooth(self, nb):
        t = self._tab(nb, "BLUETOOTH / Wi-Fi")
        _label(t, "Simulation d'une connexion sécurisée sans-fil (Bluetooth / Wi-Fi / UDP)",
               size=9, color=FG2).pack(anchor="w", padx=20, pady=(14,4))

        row = tk.Frame(t, bg=CARD); row.pack(fill="x", padx=20, pady=4)

        # Choix du protocole
        _label(row, "Protocole :", size=9, color=FG2).pack(side="left", padx=(0,8))
        proto_var = tk.StringVar(value="Bluetooth")
        for p in ["Bluetooth", "Wi-Fi (WPA3)", "UDP/IP"]:
            tk.Radiobutton(row, text=p, variable=proto_var, value=p,
                           bg=CARD, fg=FG, selectcolor=BORDER,
                           activebackground=CARD, font=(FONT, 9)).pack(side="left", padx=6)

        # Journal d'activité en temps réel
        _label(t, "Journal d'activité :", size=9, color=FG2, bold=True
               ).pack(anchor="w", padx=20, pady=(10,2))
        journal = scrolledtext.ScrolledText(t, height=10, bg="#080b10", fg=ACCENT,
                                             font=(FONT, 9), relief="flat", bd=0,
                                             state="disabled")
        journal.pack(fill="x", padx=20)

        self._bt_running = False

        def _write_journal(msg, color=ACCENT):
            journal.config(state="normal")
            journal.tag_config(color, foreground=color)
            journal.insert("end", msg + "\n", color)
            journal.see("end")
            journal.config(state="disabled")

        def _clear_journal():
            journal.config(state="normal")
            journal.delete("1.0", "end")
            journal.config(state="disabled")

        def _simulate():
            if self._bt_running:
                return
            self._bt_running = True
            _clear_journal()
            proto = proto_var.get()

            # Scénarios selon protocole
            if proto == "Bluetooth":
                steps = [
                    (0.0,  "[INFO]   Initialisation de l'adaptateur Bluetooth...",      ACCENT2),
                    (0.4,  "[SCAN]   Recherche d'appareils à proximité...",              ACCENT2),
                    (0.9,  "[FOUND]  Appareil détecté : 'Smartphone-BT-7A:3C'",         ACCENT),
                    (1.3,  "[PAIR]   Tentative d'appairage en cours...",                 WARN),
                    (1.8,  "[OK]     Appairage réussi — Code PIN échangé",              ACCENT),
                    (2.1,  "[SEC]    Négociation du chiffrement Bluetooth AES-CCM...",  ACCENT2),
                    (2.6,  "[OK]     Canal chiffré établi (AES-CCM 128 bits)",          ACCENT),
                    (3.0,  "[TX]     Envoi du paquet #1 : 'Hello' → chiffré",           ACCENT),
                    (3.3,  "[TX]     Envoi du paquet #2 : données capteur → chiffré",   ACCENT),
                    (3.6,  "[RX]     Paquet reçu et déchiffré avec succès",             ACCENT),
                    (4.0,  "[SECURE] Session Bluetooth sécurisée terminée ✅",           ACCENT),
                ]
            elif proto == "Wi-Fi (WPA3)":
                steps = [
                    (0.0,  "[INFO]   Initialisation de l'interface Wi-Fi...",           ACCENT2),
                    (0.5,  "[SCAN]   Scan des réseaux disponibles...",                  ACCENT2),
                    (1.0,  "[FOUND]  SSID détecté : 'LabNet-WPA3' (signal: -42 dBm)",  ACCENT),
                    (1.4,  "[AUTH]   Authentification WPA3-SAE (Dragonfly handshake)",  WARN),
                    (2.0,  "[OK]     Authentification réussie",                          ACCENT),
                    (2.3,  "[DHCP]   Attribution IP : 192.168.1.42",                    ACCENT2),
                    (2.7,  "[SEC]    Session chiffrée GCMP-256 établie",                ACCENT),
                    (3.0,  "[TX]     Envoi HTTP/S → TLS 1.3 + AES-256-GCM",            ACCENT),
                    (3.4,  "[RX]     Réponse reçue et authentifiée (MAC valide)",       ACCENT),
                    (3.8,  "[SECURE] Communication Wi-Fi sécurisée terminée ✅",         ACCENT),
                ]
            else:  # UDP/IP
                steps = [
                    (0.0,  "[INFO]   Initialisation socket UDP — port 9999",            ACCENT2),
                    (0.4,  "[KEY]    Génération clé AES-256 aléatoire",                 ACCENT2),
                    (0.7,  "[KEY]    Clé: a3f9...8e12 (tronquée)",                      FG2),
                    (1.0,  "[TX]     Paquet UDP #1 chiffré AES-CBC → envoi",            ACCENT),
                    (1.3,  "[TX]     Paquet UDP #2 chiffré AES-CBC → envoi",            ACCENT),
                    (1.6,  "[RX]     Paquet reçu — IV extrait — déchiffrement...",      WARN),
                    (2.0,  "[OK]     Message déchiffré : 'Donnée capteur #1'",          ACCENT),
                    (2.3,  "[RX]     Paquet #2 déchiffré : 'Donnée capteur #2'",        ACCENT),
                    (2.7,  "[SECURE] Transmission UDP chiffrée terminée ✅",             ACCENT),
                ]

            def _run_steps():
                for delay, msg, color in steps:
                    import time as _t
                    _t.sleep(delay if delay == 0 else 0.5)
                    self.after(0, lambda m=msg, c=color: _write_journal(m, c))
                self._bt_running = False

            threading.Thread(target=_run_steps, daemon=True).start()

        bf = tk.Frame(t, bg=CARD); bf.pack(padx=20, pady=10, anchor="w")
        _btn(bf, "▶ SIMULER LA CONNEXION", _simulate, color=ACCENT).pack(side="left", padx=6)
        _btn(bf, "✕ EFFACER JOURNAL",
             lambda: _clear_journal(), color=BORDER).pack(side="left", padx=6)


# =============================================================================
# INTERFACE PRINCIPALE
# =============================================================================
class CryptoLabUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("CryptoLab")
        self.geometry("1200x860")
        self.minsize(900, 650)
        self.configure(bg=BG)

        # ── Sidebar ──────────────────────────────────────────────────────────
        sidebar = tk.Frame(self, bg=PANEL, width=210)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        # Logo
        logo_f = tk.Frame(sidebar, bg=PANEL)
        logo_f.pack(fill="x", pady=(20, 0))
        tk.Label(logo_f, text="◈", fg=ACCENT, bg=PANEL,
                 font=(FONT, 22, "bold")).pack()
        tk.Label(logo_f, text="CryptoLab", fg=ACCENT, bg=PANEL,
                 font=("Helvetica", 13, "bold")).pack()
        tk.Label(logo_f, text="Laboratoire de Cryptographie", fg=FG2, bg=PANEL,
                 font=(FONT, 7)).pack(pady=(0, 16))
        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill="x", padx=16, pady=6)

        # ── Main container ────────────────────────────────────────────────────
        container = tk.Frame(self, bg=BG)
        container.pack(side="right", fill="both", expand=True)
        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)

        # ── Pages ─────────────────────────────────────────────────────────────
        self.frames = {}
        pages = [
            ("DASHBOARD",   "Dashboard",      Dashboard),
            ("TP 1",        "ClassicalPage",  ClassicalPage),
            ("TP 2",        "SymmetricPage",  SymmetricPage),
            ("TP 3",        "AsymmetricPage", AsymmetricPage),
            ("TP 4",        "HashingPage",    HashingPage),
            ("TP 5",        "SignaturesPage", SignaturesPage),
            ("TP 6",        "ApplicationPage",ApplicationPage),
        ]

        subtitles = {
            "DASHBOARD":  "Accueil",
            "TP 1":       "Classique",
            "TP 2":       "Symétrique",
            "TP 3":       "Asymétrique",
            "TP 4":       "Hachage",
            "TP 5":       "Signatures",
            "TP 6":       "Application",
        }

        for _, page_name, PageClass in pages:
            frame = PageClass(parent=container, controller=self)
            self.frames[page_name] = frame
            frame.grid(row=0, column=0, sticky="nsew")

        # ── Nav buttons ───────────────────────────────────────────────────────
        self._nav_buttons = {}
        for nav_lbl, page_name, _ in pages:
            btn_f = tk.Frame(sidebar, bg=PANEL, cursor="hand2")
            btn_f.pack(fill="x")
            indicator = tk.Frame(btn_f, bg=PANEL, width=4)
            indicator.pack(side="left", fill="y")
            inner = tk.Frame(btn_f, bg=PANEL)
            inner.pack(side="left", fill="both", expand=True, padx=8, pady=0)
            lbl_main = tk.Label(inner, text=nav_lbl, fg=FG2, bg=PANEL,
                                font=(FONT, 10, "bold"), anchor="w")
            lbl_main.pack(fill="x")
            lbl_sub  = tk.Label(inner, text=subtitles[nav_lbl], fg=FG2, bg=PANEL,
                                font=(FONT, 8), anchor="w")
            lbl_sub.pack(fill="x", pady=(0, 4))

            def _make_hover(bf, ind, lm, ls, pn):
                def enter(e):
                    if self._active != pn:
                        bf.config(bg=CARD); ind.config(bg=CARD)
                        lm.config(bg=CARD); ls.config(bg=CARD)
                        inner.config(bg=CARD)
                def leave(e):
                    if self._active != pn:
                        bf.config(bg=PANEL); ind.config(bg=PANEL)
                        lm.config(bg=PANEL); ls.config(bg=PANEL)
                        inner.config(bg=PANEL)
                def click(e):
                    self.show_frame(pn)
                for w in (bf, ind, inner, lm, ls):
                    w.bind("<Enter>", enter)
                    w.bind("<Leave>", leave)
                    w.bind("<Button-1>", click)
            _make_hover(btn_f, indicator, lbl_main, lbl_sub, page_name)
            self._nav_buttons[page_name] = (btn_f, indicator, lbl_main, lbl_sub, inner)

        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill="x", padx=16, pady=12)
        tk.Label(sidebar, text="© 2025 CryptoLab", fg=FG2, bg=PANEL,
                 font=(FONT, 7)).pack(side="bottom", pady=10)

        self._active = None
        self.show_frame("Dashboard")

    def show_frame(self, page_name: str):
        # Reset previous active
        if self._active and self._active in self._nav_buttons:
            bf, ind, lm, ls, inn = self._nav_buttons[self._active]
            for w in (bf, ind, lm, ls, inn):
                w.config(bg=PANEL)
            lm.config(fg=FG2); ls.config(fg=FG2)
            ind.config(bg=PANEL)

        # Set new active
        self._active = page_name
        if page_name in self._nav_buttons:
            bf, ind, lm, ls, inn = self._nav_buttons[page_name]
            for w in (bf, inn):
                w.config(bg=CARD)
            ind.config(bg=ACCENT, width=4)
            lm.config(fg=ACCENT, bg=CARD)
            ls.config(fg=FG2, bg=CARD)

        self.frames[page_name].tkraise()
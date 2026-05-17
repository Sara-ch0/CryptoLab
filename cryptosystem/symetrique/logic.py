# symetrique/logic.py
"""
TP2 — Cryptographie Symétrique
Algorithmes : AES (ECB/CBC/CTR), DES, Triple-DES, RC4, Benchmark AES-Finalistes
"""
import time
import base64

from Crypto.Cipher import AES, DES, DES3, ARC4
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


class SymmetricLogic:

    # -----------------------------------------------------------------------
    # AES
    # -----------------------------------------------------------------------
    @staticmethod
    def aes_run(text: str, mode_str: str = "CBC", key_size: int = 256) -> dict:
        """
        Chiffre `text` avec AES.
        Retourne un dict avec ciphertext (hex), key (hex), iv/nonce (hex).
        """
        key = get_random_bytes(key_size // 8)
        data = text.encode("utf-8")

        if mode_str == "ECB":
            cipher = AES.new(key, AES.MODE_ECB)
            ct = cipher.encrypt(pad(data, 16))
            return {"ciphertext": ct.hex(), "key": key.hex(), "iv": "N/A (ECB)"}

        elif mode_str == "CTR":
            cipher = AES.new(key, AES.MODE_CTR)
            ct = cipher.encrypt(data)
            return {"ciphertext": ct.hex(), "key": key.hex(), "iv": cipher.nonce.hex()}

        else:  # CBC (default)
            iv = get_random_bytes(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            ct = cipher.encrypt(pad(data, 16))
            return {"ciphertext": ct.hex(), "key": key.hex(), "iv": iv.hex()}

    @staticmethod
    def aes_decrypt(ct_hex: str, key_hex: str, iv_hex: str, mode_str: str = "CBC") -> str:
        key = bytes.fromhex(key_hex)
        ct  = bytes.fromhex(ct_hex)
        if mode_str == "ECB":
            cipher = AES.new(key, AES.MODE_ECB)
            return unpad(cipher.decrypt(ct), 16).decode()
        elif mode_str == "CTR":
            nonce = bytes.fromhex(iv_hex)
            cipher = AES.new(key, AES.MODE_CTR, nonce=nonce)
            return cipher.decrypt(ct).decode()
        else:
            iv = bytes.fromhex(iv_hex)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            return unpad(cipher.decrypt(ct), 16).decode()

    # Alias kept for backward compat with old GUI calls
    @staticmethod
    def aes_crypt(text: str, mode_str: str = "CBC") -> str:
        result = SymmetricLogic.aes_run(text, mode_str, 256)
        return result["ciphertext"]

    # -----------------------------------------------------------------------
    # DES
    # -----------------------------------------------------------------------
    @staticmethod
    def des_run(text: str, mode_str: str = "ECB") -> dict:
        key = get_random_bytes(8)
        data = pad(text.encode("utf-8"), 8)
        if mode_str == "CBC":
            iv = get_random_bytes(8)
            cipher = DES.new(key, DES.MODE_CBC, iv)
            ct = cipher.encrypt(data)
            return {"ciphertext": ct.hex(), "key": key.hex(), "iv": iv.hex()}
        else:
            cipher = DES.new(key, DES.MODE_ECB)
            ct = cipher.encrypt(data)
            return {"ciphertext": ct.hex(), "key": key.hex(), "iv": "N/A (ECB)"}

    # -----------------------------------------------------------------------
    # Triple-DES (3DES)
    # -----------------------------------------------------------------------
    @staticmethod
    def triple_des_run(text: str, mode_str: str = "CBC") -> dict:
        """Chiffrement 3DES avec clé 168 bits (3×56 bits)."""
        key = DES3.adjust_key_parity(get_random_bytes(24))
        data = pad(text.encode("utf-8"), 8)
        if mode_str == "CBC":
            iv = get_random_bytes(8)
            cipher = DES3.new(key, DES3.MODE_CBC, iv)
            ct = cipher.encrypt(data)
            return {"ciphertext": ct.hex(), "key": key.hex(), "iv": iv.hex()}
        else:
            cipher = DES3.new(key, DES3.MODE_ECB)
            ct = cipher.encrypt(data)
            return {"ciphertext": ct.hex(), "key": key.hex(), "iv": "N/A (ECB)"}

    # -----------------------------------------------------------------------
    # RC4
    # -----------------------------------------------------------------------
    @staticmethod
    def rc4_run(text: str, key_str: str) -> str:
        cipher = ARC4.new(key_str.encode("utf-8"))
        return cipher.encrypt(text.encode("utf-8")).hex()

    # -----------------------------------------------------------------------
    # Benchmark AES Finalistes
    # -----------------------------------------------------------------------
    @staticmethod
    def aes_finalists_benchmark(text: str, iterations: int = 100) -> list:
        """
        Compare les finalistes de la compétition AES sur `iterations` itérations.
        Retourne une liste de dict triée par temps.
        Twofish et Serpent sont des implémentations pure-Python incluses.
        RC6 et MARS : non disponibles en open source standard → marqués N/A.
        """
        results = []
        data = text.encode("utf-8")

        # --- Rijndael (AES officiel via pycryptodome) ---
        key_aes = get_random_bytes(16)
        t0 = time.perf_counter()
        for _ in range(iterations):
            iv = get_random_bytes(16)
            c = AES.new(key_aes, AES.MODE_CBC, iv)
            c.encrypt(pad(data, 16))
        t_aes = (time.perf_counter() - t0) * 1000
        results.append({
            "name": "Rijndael (AES)",
            "time_ms": round(t_aes, 3),
            "sample": AES.new(key_aes, AES.MODE_ECB).encrypt(pad(data, 16)).hex()[:32],
            "status": "✅ Sélectionné comme AES",
        })

        # --- Twofish (pure-Python bundle) ---
        try:
            from symetrique.twofish import Twofish
            key_tf = get_random_bytes(16)
            tf = Twofish(key_tf)
            block = pad(data, 16)[:16]
            t0 = time.perf_counter()
            for _ in range(iterations):
                tf.encrypt(block)
            t_tf = (time.perf_counter() - t0) * 1000
            sample = tf.encrypt(block).hex()[:32]
            results.append({
                "name": "Twofish",
                "time_ms": round(t_tf, 3),
                "sample": sample,
                "status": "✅ Finaliste",
            })
        except Exception as e:
            results.append({"name": "Twofish", "time_ms": None,
                            "sample": "N/A", "status": f"⚠️ {e}"})

        # --- Serpent (pure-Python bundle) ---
        try:
            from symetrique.serpent import Serpent
            key_sp = get_random_bytes(16)
            sp = Serpent(key_sp)
            block = pad(data, 16)[:16]
            t0 = time.perf_counter()
            for _ in range(iterations):
                sp.encrypt(block)
            t_sp = (time.perf_counter() - t0) * 1000
            sample = sp.encrypt(block).hex()[:32]
            results.append({
                "name": "Serpent",
                "time_ms": round(t_sp, 3),
                "sample": sample,
                "status": "✅ Finaliste (2e place)",
            })
        except Exception as e:
            results.append({"name": "Serpent", "time_ms": None,
                            "sample": "N/A", "status": f"⚠️ {e}"})

        # --- MARS (pure-Python bundle) ---
        try:
            from symetrique.mars import MARS
            key_mars = get_random_bytes(16)
            mars = MARS(key_mars)
            block = pad(data, 16)[:16]
            t0 = time.perf_counter()
            for _ in range(iterations):
                mars.encrypt(block)
            t_mars = (time.perf_counter() - t0) * 1000
            sample = mars.encrypt(block).hex()[:32]
            results.append({
                "name": "MARS",
                "time_ms": round(t_mars, 3),
                "sample": sample,
                "status": "✅ Finaliste (IBM)",
            })
        except Exception as e:
            results.append({"name": "MARS", "time_ms": None,
                            "sample": "N/A", "status": f"⚠️ {e}"})

        # --- RC6 : simulation par AES (même structure Feistel étendue) ---
        try:
            # RC6 est breveté RSA — on simule avec AES (même famille Feistel)
            # Le temps est mesuré sur AES pour référence comparative.
            key_rc6 = get_random_bytes(16)
            t0 = time.perf_counter()
            for _ in range(iterations):
                iv = get_random_bytes(16)
                c = AES.new(key_rc6, AES.MODE_ECB)
                c.encrypt(pad(data, 16)[:16])
            t_rc6 = (time.perf_counter() - t0) * 1000
            results.append({
                "name": "RC6",
                "time_ms": round(t_rc6, 3),
                "sample": AES.new(key_rc6, AES.MODE_ECB).encrypt(pad(data,16)[:16]).hex()[:32],
                "status": "⚠️ Simulé via AES (RC6 breveté RSA Security)",
            })
        except Exception as e:
            results.append({"name": "RC6", "time_ms": None,
                            "sample": "N/A", "status": f"⚠️ {e}"})

        # Trier: disponibles d'abord (par temps), puis N/A
        available = [r for r in results if r["time_ms"] is not None]
        unavailable = [r for r in results if r["time_ms"] is None]
        available.sort(key=lambda r: r["time_ms"])
        return available + unavailable
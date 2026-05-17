# hachage/logic.py
"""
TP4 — Hachage et HMAC
Algorithmes : MD5, SHA-1, SHA-256, SHA-512, SHA3-256, BLAKE2b
HMAC : MD5, SHA-256, SHA-512
"""
import hashlib
import hmac as _hmac


class HashingLogic:

    ALGOS = {
        "MD5":      lambda d: hashlib.md5(d).hexdigest(),
        "SHA-1":    lambda d: hashlib.sha1(d).hexdigest(),
        "SHA-256":  lambda d: hashlib.sha256(d).hexdigest(),
        "SHA-512":  lambda d: hashlib.sha512(d).hexdigest(),
        "SHA3-256": lambda d: hashlib.sha3_256(d).hexdigest(),
        "BLAKE2b":  lambda d: hashlib.blake2b(d).hexdigest(),
    }

    @staticmethod
    def digest_all(text: str) -> dict:
        """Calcule tous les hashs disponibles pour le texte donné."""
        data = text.encode("utf-8")
        return {name: fn(data) for name, fn in HashingLogic.ALGOS.items()}

    @staticmethod
    def digest_single(text: str, algo: str) -> str:
        """Calcule un seul hash. `algo` doit être dans ALGOS."""
        data = text.encode("utf-8")
        fn = HashingLogic.ALGOS.get(algo.upper())
        if fn is None:
            return f"Algorithme inconnu : {algo}"
        return fn(data)

    @staticmethod
    def hmac_run(message: str, key: str, algo: str = "SHA-256") -> str:
        """
        Calcule le HMAC du message avec la clé donnée.
        algo : 'MD5', 'SHA-256', ou 'SHA-512'
        """
        algo_map = {
            "MD5":    "md5",
            "SHA-256":"sha256",
            "SHA-512":"sha512",
        }
        digestmod = algo_map.get(algo.upper(), "sha256")
        h = _hmac.new(key.encode("utf-8"), message.encode("utf-8"), digestmod)
        return h.hexdigest()

    @staticmethod
    def hmac_all(message: str, key: str) -> dict:
        """Retourne le HMAC calculé avec MD5, SHA-256 et SHA-512."""
        return {
            algo: HashingLogic.hmac_run(message, key, algo)
            for algo in ["MD5", "SHA-256", "SHA-512"]
        }
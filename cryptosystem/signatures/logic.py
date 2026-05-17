# signatures/logic.py
"""
TP5 — Signatures Numériques
Algorithmes : RSA-PSS, RSA-PKCS1v15, DSA, ECDSA, ElGamal Signature
Chaque algorithme expose sign() et verify() -> True/False
"""
import secrets
import hashlib
import math

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa
from cryptography.exceptions import InvalidSignature


def _is_prime(n, k=8):
    if n < 2: return False
    if n in (2, 3): return True
    if n % 2 == 0: return False
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1; d //= 2
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1: break
        else:
            return False
    return True


def _gen_prime(bits):
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(p):
            return p


class SignatureLogic:

    # RSA-PSS
    @staticmethod
    def rsa_pss_sign(message: str) -> tuple:
        priv = rsa.generate_private_key(65537, 2048)
        sig = priv.sign(
            message.encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return sig.hex(), priv.public_key()

    @staticmethod
    def rsa_pss_verify(message: str, sig_hex: str, pub_key) -> bool:
        try:
            pub_key.verify(
                bytes.fromhex(sig_hex), message.encode(),
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
            return True
        except InvalidSignature:
            return False

    # RSA PKCS1v15
    @staticmethod
    def rsa_pkcs1v15_sign(message: str) -> tuple:
        priv = rsa.generate_private_key(65537, 2048)
        sig = priv.sign(message.encode(), padding.PKCS1v15(), hashes.SHA256())
        return sig.hex(), priv.public_key()

    @staticmethod
    def rsa_pkcs1v15_verify(message: str, sig_hex: str, pub_key) -> bool:
        try:
            pub_key.verify(bytes.fromhex(sig_hex), message.encode(),
                           padding.PKCS1v15(), hashes.SHA256())
            return True
        except InvalidSignature:
            return False

    # DSA
    @staticmethod
    def dsa_sign(message: str) -> tuple:
        priv = dsa.generate_private_key(key_size=2048)
        sig = priv.sign(message.encode(), hashes.SHA256())
        return sig.hex(), priv.public_key()

    @staticmethod
    def dsa_verify(message: str, sig_hex: str, pub_key) -> bool:
        try:
            pub_key.verify(bytes.fromhex(sig_hex), message.encode(), hashes.SHA256())
            return True
        except InvalidSignature:
            return False

    # ECDSA
    @staticmethod
    def ecdsa_sign(message: str) -> tuple:
        priv = ec.generate_private_key(ec.SECP256R1())
        sig = priv.sign(message.encode(), ec.ECDSA(hashes.SHA256()))
        return sig.hex(), priv.public_key()

    @staticmethod
    def ecdsa_verify(message: str, sig_hex: str, pub_key) -> bool:
        try:
            pub_key.verify(bytes.fromhex(sig_hex), message.encode(),
                           ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False

    # ElGamal Signature (pure Python)
    @staticmethod
    def elgamal_sig_gen(bits: int = 64) -> dict:
        p = _gen_prime(bits)
        g = 2
        while pow(g, (p - 1) // 2, p) == 1:
            g += 1
        x = secrets.randbelow(p - 3) + 2
        y = pow(g, x, p)
        return {"p": p, "g": g, "y": y, "x": x}

    @staticmethod
    def elgamal_sig_sign(message: str, params: dict) -> dict:
        p, g, x = params["p"], params["g"], params["x"]
        h = int(hashlib.sha256(message.encode()).hexdigest(), 16) % (p - 1)
        while True:
            k = secrets.randbelow(p - 3) + 2
            if math.gcd(k, p - 1) == 1:
                break
        r = pow(g, k, p)
        k_inv = pow(k, -1, p - 1)
        s = (k_inv * (h - x * r)) % (p - 1)
        return {"r": r, "s": s}

    @staticmethod
    def elgamal_sig_verify(message: str, sig: dict, params: dict) -> bool:
        p, g, y = params["p"], params["g"], params["y"]
        r, s = sig["r"], sig["s"]
        if not (0 < r < p) or s == 0:
            return False
        h = int(hashlib.sha256(message.encode()).hexdigest(), 16) % (p - 1)
        lhs = pow(g, h, p)
        rhs = (pow(y, r, p) * pow(r, s, p)) % p
        return lhs == rhs
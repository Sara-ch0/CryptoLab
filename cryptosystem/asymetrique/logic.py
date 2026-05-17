# asymetrique/logic.py
"""
TP3 — Cryptographie Asymétrique
Algorithmes : RSA (OAEP), Diffie-Hellman, ElGamal, ECDH
"""
import secrets
import hashlib
import base64

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_prime_miller(n: int, k: int = 10) -> bool:
    """Miller-Rabin primality test."""
    if n < 2: return False
    if n == 2 or n == 3: return True
    if n % 2 == 0: return False
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime_miller(p):
            return p


def _primitive_root(p: int) -> int:
    """Find a primitive root modulo p (p must be prime)."""
    phi = p - 1
    # Factorize phi — simple trial division for small phi
    factors = set()
    n = phi
    d = 2
    while d * d <= n:
        if n % d == 0:
            factors.add(d)
            while n % d == 0:
                n //= d
        d += 1
    if n > 1:
        factors.add(n)
    for g in range(2, p):
        if all(pow(g, phi // f, p) != 1 for f in factors):
            return g
    return 2


# ---------------------------------------------------------------------------
# RSA
# ---------------------------------------------------------------------------

class AsymmetricLogic:

    @staticmethod
    def rsa_full_gen(bits: int = 2048):
        """Génère une paire de clés RSA. Retourne (private_pem, public_pem)."""
        key = RSA.generate(bits)
        return key.export_key().decode(), key.publickey().export_key().decode()

    @staticmethod
    def rsa_encrypt(plaintext: str, public_pem: str) -> str:
        """Chiffrement RSA-OAEP. Retourne le ciphertext en Base64."""
        pub_key = RSA.import_key(public_pem)
        cipher = PKCS1_OAEP.new(pub_key)
        ct = cipher.encrypt(plaintext.encode("utf-8"))
        return base64.b64encode(ct).decode()

    @staticmethod
    def rsa_decrypt(ct_b64: str, private_pem: str) -> str:
        """Déchiffrement RSA-OAEP. Retourne le plaintext."""
        priv_key = RSA.import_key(private_pem)
        cipher = PKCS1_OAEP.new(priv_key)
        ct = base64.b64decode(ct_b64)
        return cipher.decrypt(ct).decode("utf-8")

    # -----------------------------------------------------------------------
    # Diffie-Hellman
    # -----------------------------------------------------------------------

    @staticmethod
    def dh_exchange(p: int, g: int, a_priv: int, b_priv: int):
        """Simule un échange Diffie-Hellman complet.
        Retourne (A_pub, B_pub, shared_secret_Alice, shared_secret_Bob).
        """
        A = pow(g, a_priv, p)
        B = pow(g, b_priv, p)
        s_alice = pow(B, a_priv, p)
        s_bob   = pow(A, b_priv, p)
        return A, B, s_alice, s_bob

    @staticmethod
    def dh_generate_params(bits: int = 64):
        """Génère des paramètres DH simples (p premier, g racine primitive)."""
        p = _generate_prime(bits)
        g = _primitive_root(p)
        a = secrets.randbelow(p - 2) + 2
        b = secrets.randbelow(p - 2) + 2
        return p, g, a, b

    # -----------------------------------------------------------------------
    # ElGamal
    # -----------------------------------------------------------------------

    @staticmethod
    def elgamal_gen_keys(bits: int = 64):
        """
        Génère les paramètres ElGamal: (p, g, y_pub, x_priv).
        p premier, g racine primitive de p, x privé, y = g^x mod p.
        """
        p = _generate_prime(bits)
        g = _primitive_root(p)
        x = secrets.randbelow(p - 2) + 2       # clé privée
        y = pow(g, x, p)                        # clé publique
        return p, g, y, x

    @staticmethod
    def elgamal_encrypt(m: int, p: int, g: int, y: int):
        """
        Chiffre le message entier m ∈ [1, p-1].
        Retourne (c1, c2).
        """
        k = secrets.randbelow(p - 2) + 1
        c1 = pow(g, k, p)
        c2 = (m * pow(y, k, p)) % p
        return c1, c2

    @staticmethod
    def elgamal_decrypt(c1: int, c2: int, p: int, x: int) -> int:
        """Déchiffre le ciphertext ElGamal (c1, c2) avec la clé privée x."""
        s = pow(c1, x, p)
        s_inv = pow(s, -1, p)
        return (c2 * s_inv) % p

    @staticmethod
    def elgamal_full_demo(message_int: int, bits: int = 64) -> dict:
        """Démonstration complète ElGamal: génération → chiffrement → déchiffrement."""
        p, g, y, x = AsymmetricLogic.elgamal_gen_keys(bits)
        # Borner m dans [2, p-2]
        m = message_int % (p - 2) + 2
        c1, c2 = AsymmetricLogic.elgamal_encrypt(m, p, g, y)
        recovered = AsymmetricLogic.elgamal_decrypt(c1, c2, p, x)
        return {
            "p": p, "g": g, "y_pub": y, "x_priv": x,
            "original_m": m, "c1": c1, "c2": c2, "recovered_m": recovered,
            "success": recovered == m,
        }

    # -----------------------------------------------------------------------
    # ECDH
    # -----------------------------------------------------------------------

    @staticmethod
    def ecdh_exchange() -> dict:
        """
        Simule un échange ECDH sur la courbe SECP256R1.
        Retourne les clés publiques (hex) et le secret partagé (hex).
        """
        # Alice
        alice_private = ec.generate_private_key(ec.SECP256R1())
        alice_public  = alice_private.public_key()

        # Bob
        bob_private = ec.generate_private_key(ec.SECP256R1())
        bob_public  = bob_private.public_key()

        # Échange
        alice_shared = alice_private.exchange(ec.ECDH(), bob_public)
        bob_shared   = bob_private.exchange(ec.ECDH(), alice_public)

        # Dérivation de clé
        derived_alice = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b"ecdh"
        ).derive(alice_shared)
        derived_bob = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b"ecdh"
        ).derive(bob_shared)

        alice_pub_hex = alice_public.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        bob_pub_hex = bob_public.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()

        return {
            "alice_public": alice_pub_hex,
            "bob_public":   bob_pub_hex,
            "alice_derived_key": derived_alice.hex(),
            "bob_derived_key":   derived_bob.hex(),
            "keys_match": derived_alice == derived_bob,
        }
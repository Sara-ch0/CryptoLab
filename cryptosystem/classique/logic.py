# classique/logic.py
"""
TP1 — Chiffrement Classique
Algorithmes : César, Vigenère, Affine, Hill 2×2, Hill 3×3, OTP (Vernam)
"""
import base64
import secrets
import math


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def _mod_inverse(a, m):
    """Extended Euclidean Algorithm to find modular inverse of a mod m."""
    if _gcd(a, m) != 1:
        raise ValueError(f"{a} has no inverse mod {m}")
    old_r, r = a, m
    old_s, s = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    return old_s % m


def _mat3_det(m):
    """Compute determinant of a 3×3 matrix (flat list, row-major)."""
    a = m
    return (a[0]*(a[4]*a[8] - a[5]*a[7])
            - a[1]*(a[3]*a[8] - a[5]*a[6])
            + a[2]*(a[3]*a[7] - a[4]*a[6]))


def _mat3_adjugate(m):
    """Return adjugate (transpose of cofactor matrix) of a 3×3 matrix."""
    a = m
    return [
         (a[4]*a[8] - a[5]*a[7]),  -(a[1]*a[8] - a[2]*a[7]),  (a[1]*a[5] - a[2]*a[4]),
        -(a[3]*a[8] - a[5]*a[6]),   (a[0]*a[8] - a[2]*a[6]), -(a[0]*a[5] - a[2]*a[3]),
         (a[3]*a[7] - a[4]*a[6]),  -(a[0]*a[7] - a[1]*a[6]),  (a[0]*a[4] - a[1]*a[3]),
    ]


def _mat3_mul_vec(mat, vec):
    """Multiply 3×3 matrix (flat, 9 elements) by a vector of length 3, mod 26."""
    return [
        (mat[0]*vec[0] + mat[1]*vec[1] + mat[2]*vec[2]) % 26,
        (mat[3]*vec[0] + mat[4]*vec[1] + mat[5]*vec[2]) % 26,
        (mat[6]*vec[0] + mat[7]*vec[1] + mat[8]*vec[2]) % 26,
    ]


class ClassicalLogic:

    # ------------------------------------------------------------------
    # César
    # ------------------------------------------------------------------
    @staticmethod
    def caesar(text: str, k: int, decrypt: bool = False) -> str:
        shift = -k if decrypt else k
        result = []
        for c in text:
            if c.isupper():
                result.append(chr((ord(c) - 65 + shift) % 26 + 65))
            elif c.islower():
                result.append(chr((ord(c) - 97 + shift) % 26 + 97))
            else:
                result.append(c)
        return "".join(result)

    # ------------------------------------------------------------------
    # Vigenère (majuscules/minuscules préservées, espaces conservés)
    # ------------------------------------------------------------------
    @staticmethod
    def vigenere(text: str, key: str, decrypt: bool = False) -> str:
        key_clean = "".join(filter(str.isalpha, key.upper()))
        if not key_clean:
            return text
        result = []
        ki = 0
        for c in text:
            if c.isalpha():
                shift = ord(key_clean[ki % len(key_clean)]) - 65
                result.append(ClassicalLogic.caesar(c, -shift if decrypt else shift))
                ki += 1
            else:
                result.append(c)
        return "".join(result)

    # ------------------------------------------------------------------
    # Affine
    # ------------------------------------------------------------------
    @staticmethod
    def affine(text: str, a: int, b: int, decrypt: bool = False) -> str:
        try:
            a_inv = _mod_inverse(a % 26, 26)
        except ValueError:
            return "Erreur : 'a' doit être premier avec 26 (valeurs valides: 1,3,5,7,9,11,15,17,19,21,23,25)"
        result = []
        for c in text:
            if c.isalpha():
                base = 65 if c.isupper() else 97
                x = ord(c) - base
                y = (a_inv * (x - b)) % 26 if decrypt else (a * x + b) % 26
                result.append(chr(y + base))
            else:
                result.append(c)
        return "".join(result)

    # ------------------------------------------------------------------
    # Hill 2×2
    # ------------------------------------------------------------------
    @staticmethod
    def hill_2x2(text: str, mat: list, decrypt: bool = False) -> str:
        text = "".join(filter(str.isalpha, text.upper()))
        if len(text) % 2 != 0:
            text += "X"
        a, b, c, d = mat
        det = (a * d - b * c) % 26
        try:
            if decrypt:
                det_inv = _mod_inverse(det, 26)
                a, b, c, d = (d*det_inv)%26, (-b*det_inv)%26, (-c*det_inv)%26, (a*det_inv)%26
            result = []
            for i in range(0, len(text), 2):
                v = [ord(text[i]) - 65, ord(text[i+1]) - 65]
                result.append(chr((a*v[0] + b*v[1]) % 26 + 65))
                result.append(chr((c*v[0] + d*v[1]) % 26 + 65))
            return "".join(result)
        except ValueError:
            return "Erreur : Matrice Hill 2×2 non inversible mod 26 (det=0 ou gcd(det,26)≠1)"

    # ------------------------------------------------------------------
    # Hill 3×3
    # ------------------------------------------------------------------
    @staticmethod
    def hill_3x3(text: str, mat: list, decrypt: bool = False) -> str:
        """
        mat : liste plate de 9 entiers (ligne-major).
        Vérifie gcd(det(M), 26) == 1 avant d'utiliser.
        """
        text_clean = "".join(filter(str.isalpha, text.upper()))
        # Padding pour multiple de 3
        remainder = len(text_clean) % 3
        if remainder != 0:
            text_clean += "X" * (3 - remainder)

        det = _mat3_det(mat) % 26
        if _gcd(int(det), 26) != 1:
            return (f"Erreur : Matrice Hill 3×3 non inversible mod 26\n"
                    f"det(M) mod 26 = {det}, gcd({det}, 26) = {_gcd(int(det), 26)} ≠ 1")

        working_mat = mat[:]
        if decrypt:
            det_int = _mat3_det(mat) % 26
            det_inv = _mod_inverse(int(det_int), 26)
            adj = _mat3_adjugate(mat)
            working_mat = [(det_inv * x) % 26 for x in adj]

        result = []
        for i in range(0, len(text_clean), 3):
            vec = [ord(text_clean[i+j]) - 65 for j in range(3)]
            out = _mat3_mul_vec(working_mat, vec)
            result.extend([chr(v + 65) for v in out])
        return "".join(result)

    # ------------------------------------------------------------------
    # One-Time Pad / Vernam
    # ------------------------------------------------------------------
    @staticmethod
    def otp_generate_key(length: int) -> bytes:
        """Génère une clé aléatoire de `length` octets."""
        return secrets.token_bytes(length)

    @staticmethod
    def otp_encrypt(text: str, key: bytes = None):
        """
        Chiffrement OTP (XOR octet par octet).
        Retourne (ciphertext_b64, key_b64).
        Si key est None, une clé aléatoire est générée.
        """
        data = text.encode("utf-8")
        if key is None:
            key = ClassicalLogic.otp_generate_key(len(data))
        if len(key) < len(data):
            raise ValueError("La clé OTP doit être au moins aussi longue que le message.")
        ct = bytes([d ^ k for d, k in zip(data, key)])
        return base64.b64encode(ct).decode(), base64.b64encode(key).decode()

    @staticmethod
    def otp_decrypt(ciphertext_b64: str, key_b64: str) -> str:
        """Déchiffrement OTP."""
        ct = base64.b64decode(ciphertext_b64)
        key = base64.b64decode(key_b64)
        pt = bytes([c ^ k for c, k in zip(ct, key)])
        return pt.decode("utf-8", errors="replace")
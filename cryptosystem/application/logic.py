# application/logic.py
"""
TP6 — Application Sécurisée de Communication
1. TCP Secure Chat   — RSA handshake + AES-CBC messages (threaded)
2. Paillier Voting   — Chiffrement homomorphe (addition sans déchiffrement)
3. UDP Demo          — Envoi de paquets UDP chiffrés AES-CBC en local
"""
import socket
import threading
import secrets
import hashlib
import base64
import time
import math
from queue import Queue

from Crypto.Cipher import AES, PKCS1_OAEP as _PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


# =============================================================================
# 1 — TCP Secure Chat
# =============================================================================

class SecureChannel:
    """Wraps a socket with AES-CBC encryption using a shared key."""

    def __init__(self, sock: socket.socket, aes_key: bytes):
        self.sock = sock
        self.key  = aes_key

    def send(self, message: str):
        iv  = get_random_bytes(16)
        ct  = AES.new(self.key, AES.MODE_CBC, iv).encrypt(
            pad(message.encode("utf-8"), 16)
        )
        payload = iv + ct
        # 4-byte length prefix
        self.sock.sendall(len(payload).to_bytes(4, "big") + payload)

    def recv(self) -> str:
        raw_len = self._recv_exact(4)
        if not raw_len:
            return ""
        length = int.from_bytes(raw_len, "big")
        payload = self._recv_exact(length)
        iv, ct  = payload[:16], payload[16:]
        pt = unpad(AES.new(self.key, AES.MODE_CBC, iv).decrypt(ct), 16)
        return pt.decode("utf-8")

    def _recv_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                return buf
            buf += chunk
        return buf

    def close(self):
        self.sock.close()


class SecureChatServer:
    """
    Mini-serveur TCP sécurisé.
    Protocole :
      1. Envoie sa clé publique RSA au client.
      2. Reçoit la clé AES chiffrée RSA-OAEP.
      3. Déchiffre la clé AES → canal sécurisé.
    """

    def __init__(self, host="127.0.0.1", port=9999, log_queue: Queue = None):
        self.host      = host
        self.port      = port
        self.log       = log_queue or Queue()
        self._running  = False
        self._thread   = None
        self.channel   = None
        self._rsa_key  = RSA.generate(2048)

    def start(self):
        self._running = True
        self._thread  = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((self.host, self.port))
                srv.listen(1)
                srv.settimeout(1.0)
                self.log.put(f"[SERVER] En écoute sur {self.host}:{self.port}")
                while self._running:
                    try:
                        conn, addr = srv.accept()
                    except socket.timeout:
                        continue
                    self.log.put(f"[SERVER] Connexion de {addr}")
                    self._handshake(conn)
                    break
        except Exception as e:
            self.log.put(f"[SERVER] Erreur : {e}")

    def _handshake(self, conn):
        pub_pem = self._rsa_key.publickey().export_key()
        conn.sendall(len(pub_pem).to_bytes(4, "big") + pub_pem)
        raw_len = b""
        while len(raw_len) < 4:
            raw_len += conn.recv(4 - len(raw_len))
        enc_key = b""
        length  = int.from_bytes(raw_len, "big")
        while len(enc_key) < length:
            enc_key += conn.recv(length - len(enc_key))
        cipher    = _PKCS1_OAEP.new(self._rsa_key)
        aes_key   = cipher.decrypt(enc_key)
        self.channel = SecureChannel(conn, aes_key)
        self.log.put("[SERVER] Handshake RSA réussi — canal AES-CBC établi ✅")
        self._listen_loop()

    def _listen_loop(self):
        while self._running:
            try:
                msg = self.channel.recv()
                if msg:
                    self.log.put(f"[SERVER ← CLIENT] {msg}")
            except Exception:
                break

    def send(self, message: str):
        if self.channel:
            self.channel.send(message)
            self.log.put(f"[SERVER → CLIENT] {message}")

    def stop(self):
        self._running = False


class SecureChatClient:
    """
    Mini-client TCP sécurisé.
    Protocole :
      1. Reçoit la clé publique RSA du serveur.
      2. Génère une clé AES aléatoire, la chiffre RSA-OAEP, l'envoie.
      3. Canal sécurisé établi.
    """

    def __init__(self, host="127.0.0.1", port=9999, log_queue: Queue = None):
        self.host    = host
        self.port    = port
        self.log     = log_queue or Queue()
        self.channel = None
        self._thread = None
        self._running = False

    def connect(self):
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((self.host, self.port))
            self.log.put(f"[CLIENT] Connecté à {self.host}:{self.port}")
            # Receive server RSA public key
            raw = b""
            while len(raw) < 4:
                raw += sock.recv(4 - len(raw))
            length = int.from_bytes(raw, "big")
            pub_pem = b""
            while len(pub_pem) < length:
                pub_pem += sock.recv(length - len(pub_pem))
            pub_key   = RSA.import_key(pub_pem)
            aes_key   = get_random_bytes(32)
            enc_key   = _PKCS1_OAEP.new(pub_key).encrypt(aes_key)
            sock.sendall(len(enc_key).to_bytes(4, "big") + enc_key)
            self.channel  = SecureChannel(sock, aes_key)
            self._running = True
            self.log.put("[CLIENT] Handshake RSA réussi — canal AES-CBC établi ✅")
            self._listen_loop()
        except Exception as e:
            self.log.put(f"[CLIENT] Erreur : {e}")

    def _listen_loop(self):
        while self._running:
            try:
                msg = self.channel.recv()
                if msg:
                    self.log.put(f"[CLIENT ← SERVER] {msg}")
            except Exception:
                break

    def send(self, message: str):
        if self.channel:
            self.channel.send(message)
            self.log.put(f"[CLIENT → SERVER] {message}")

    def stop(self):
        self._running = False
        if self.channel:
            self.channel.close()


# =============================================================================
# 2 — Paillier Homomorphic Voting
# =============================================================================

def _paillier_gen_prime(bits):
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        # Simple Miller-Rabin
        if _miller_rabin(p):
            return p


def _miller_rabin(n, k=8):
    if n < 4: return n >= 2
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


class PaillierVoting:
    """
    Système de vote homomorphe Paillier simplifié.
    Propriété clé : Enc(m1) × Enc(m2) mod n² = Enc(m1 + m2)
    → On peut additionner les votes CHIFFRÉS sans les déchiffrer.
    """

    def __init__(self, bits: int = 64):
        p = _paillier_gen_prime(bits)
        q = _paillier_gen_prime(bits)
        while q == p:
            q = _paillier_gen_prime(bits)
        self.n    = p * q
        self.n2   = self.n * self.n
        self.g    = self.n + 1          # simplification: g = n+1
        phi_n     = (p - 1) * (q - 1)
        self.lam  = phi_n               # lambda = phi(n) when gcd(p,q)=1... but here lcm
        # Actually lambda = lcm(p-1, q-1)
        self.lam  = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
        self.mu   = pow(self._L(pow(self.g, self.lam, self.n2)), -1, self.n)

    def _L(self, x):
        return (x - 1) // self.n

    def encrypt(self, m: int) -> int:
        """Chiffre le vote m ∈ {0, 1}."""
        r = secrets.randbelow(self.n - 2) + 2
        return (pow(self.g, m, self.n2) * pow(r, self.n, self.n2)) % self.n2

    def add_ballots(self, c1: int, c2: int) -> int:
        """Addition homomorphe : Enc(m1+m2) = c1 * c2 mod n²."""
        return (c1 * c2) % self.n2

    def decrypt(self, c: int) -> int:
        """Déchiffre le total des votes."""
        return (self._L(pow(c, self.lam, self.n2)) * self.mu) % self.n

    def run_demo(self, votes: list) -> dict:
        """
        votes : liste de 0 ou 1 (bulletins individuels).
        Retourne un résumé de la simulation.
        """
        encrypted = [self.encrypt(v) for v in votes]
        # Additionner tous les bulletins chiffrés
        tally_enc = encrypted[0]
        for c in encrypted[1:]:
            tally_enc = self.add_ballots(tally_enc, c)
        total     = self.decrypt(tally_enc)
        expected  = sum(votes)
        return {
            "votes":        votes,
            "n_bits":       self.n.bit_length(),
            "encrypted":    [hex(e)[:20] + "..." for e in encrypted],
            "tally_enc":    hex(tally_enc)[:30] + "...",
            "total_oui":    total,
            "total_non":    len(votes) - total,
            "correct":      total == expected,
        }


# =============================================================================
# 3 — UDP Encrypted Broadcast Demo
# =============================================================================

class UDPEncryptedDemo:
    """
    Simule l'envoi de paquets UDP chiffrés AES-CBC en local.
    Le serveur écoute, le client envoie un paquet chiffré.
    """

    HOST = "127.0.0.1"
    PORT = 19999

    def __init__(self, log_queue: Queue = None):
        self.log = log_queue or Queue()
        self.key = get_random_bytes(16)

    def _encrypt_packet(self, data: str) -> bytes:
        iv     = get_random_bytes(16)
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        ct     = cipher.encrypt(pad(data.encode("utf-8"), 16))
        return iv + ct

    def _decrypt_packet(self, raw: bytes) -> str:
        iv, ct = raw[:16], raw[16:]
        pt = unpad(AES.new(self.key, AES.MODE_CBC, iv).decrypt(ct), 16)
        return pt.decode("utf-8")

    def run_demo(self, messages: list) -> list:
        """
        Envoie chaque message de `messages` sur UDP localhost
        et retourne la liste des échanges loggés.
        """
        results = []
        self.log.put(f"[UDP] Clé AES partagée : {self.key.hex()}")

        received = Queue()

        def server():
            srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.HOST, self.PORT))
            srv.settimeout(2.0)
            for _ in messages:
                try:
                    data, addr = srv.recvfrom(4096)
                    pt = self._decrypt_packet(data)
                    received.put((data.hex()[:40] + "...", pt))
                except socket.timeout:
                    break
            srv.close()

        srv_thread = threading.Thread(target=server, daemon=True)
        srv_thread.start()
        time.sleep(0.1)

        cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for msg in messages:
            pkt = self._encrypt_packet(msg)
            cli.sendto(pkt, (self.HOST, self.PORT))
            self.log.put(f"[UDP CLIENT] Envoi chiffré : {pkt.hex()[:40]}...")
            time.sleep(0.05)
        cli.close()

        srv_thread.join(timeout=3.0)
        while not received.empty():
            enc_hex, plain = received.get()
            results.append({"encrypted_hex": enc_hex, "decrypted": plain})
            self.log.put(f"[UDP SERVER] Reçu et déchiffré : '{plain}'")
        return results

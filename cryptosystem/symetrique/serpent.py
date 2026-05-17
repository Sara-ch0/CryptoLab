# symetrique/serpent.py
"""
Pure-Python Serpent block cipher (128-bit block, 128/192/256-bit key).
Reference implementation for AES finalist benchmark — NOT for production use.
Based on the Serpent specification by Anderson, Biham & Knudsen.
"""

# Serpent S-Boxes (8 boxes, each mapping 4 bits -> 4 bits)
SBOXES = [
    [3,8,15,1,10,6,5,11,14,13,4,2,7,0,9,12],
    [15,12,2,7,9,0,5,10,1,11,14,8,6,13,3,4],
    [8,6,7,9,3,12,10,15,13,1,14,4,0,11,5,2],
    [0,15,11,8,12,9,6,3,13,1,2,4,10,7,5,14],
    [1,15,8,3,12,0,11,6,2,5,4,10,9,14,7,13],
    [15,5,2,11,4,10,9,12,0,3,14,8,13,6,7,1],
    [7,2,12,5,8,4,6,11,14,9,1,15,13,3,10,0],
    [1,13,15,0,14,8,2,11,7,4,12,10,9,3,5,6],
]

SBOXES_INV = [
    [13,3,11,0,10,6,5,12,1,14,4,7,15,9,8,2],
    [5,8,2,14,15,6,12,3,11,4,7,9,1,13,10,0],
    [12,9,15,4,11,14,1,2,0,3,6,13,5,8,10,7],
    [0,9,10,7,11,14,6,13,3,5,12,2,4,8,15,1],
    [5,0,8,3,10,9,7,14,2,12,11,6,4,15,13,1],
    [8,15,2,9,4,1,13,14,11,6,5,3,7,12,10,0],
    [15,10,1,13,5,3,6,0,4,9,14,7,2,12,8,11],
    [3,0,6,13,9,14,15,8,5,12,11,7,10,1,4,2],
]

PHI = 0x9e3779b9


def _rotate_left(val, n, bits=32):
    return ((val << n) | (val >> (bits - n))) & ((1 << bits) - 1)


def _rotate_right(val, n, bits=32):
    return ((val >> n) | (val << (bits - n))) & ((1 << bits) - 1)


def _to_words(data: bytes):
    assert len(data) == 16
    return [int.from_bytes(data[i:i+4], 'little') for i in range(0, 16, 4)]


def _from_words(words):
    return b"".join(w.to_bytes(4, 'little') for w in words)


def _apply_sbox(words, box_num):
    """Apply Serpent S-box to 128-bit state represented as 4 words."""
    sbox = SBOXES[box_num % 8]
    result = [0] * 4
    for bit in range(32):
        nibble = (
            ((words[0] >> bit) & 1) |
            (((words[1] >> bit) & 1) << 1) |
            (((words[2] >> bit) & 1) << 2) |
            (((words[3] >> bit) & 1) << 3)
        )
        out = sbox[nibble]
        for i in range(4):
            if (out >> i) & 1:
                result[i] |= (1 << bit)
    return result


def _apply_sbox_inv(words, box_num):
    sbox = SBOXES_INV[box_num % 8]
    result = [0] * 4
    for bit in range(32):
        nibble = (
            ((words[0] >> bit) & 1) |
            (((words[1] >> bit) & 1) << 1) |
            (((words[2] >> bit) & 1) << 2) |
            (((words[3] >> bit) & 1) << 3)
        )
        out = sbox[nibble]
        for i in range(4):
            if (out >> i) & 1:
                result[i] |= (1 << bit)
    return result


def _linear_transform(words):
    x0, x1, x2, x3 = words
    x0 = _rotate_left(x0, 13)
    x2 = _rotate_left(x2, 3)
    x1 = x1 ^ x0 ^ x2
    x3 = x3 ^ x2 ^ ((x0 << 3) & 0xFFFFFFFF)
    x1 = _rotate_left(x1, 1)
    x3 = _rotate_left(x3, 7)
    x0 = x0 ^ x1 ^ x3
    x2 = x2 ^ x3 ^ ((x1 << 7) & 0xFFFFFFFF)
    x0 = _rotate_left(x0, 5)
    x2 = _rotate_left(x2, 22)
    return [x0, x1, x2, x3]


def _linear_transform_inv(words):
    x0, x1, x2, x3 = words
    x2 = _rotate_right(x2, 22)
    x0 = _rotate_right(x0, 5)
    x2 = x2 ^ x3 ^ ((x1 << 7) & 0xFFFFFFFF)
    x0 = x0 ^ x1 ^ x3
    x3 = _rotate_right(x3, 7)
    x1 = _rotate_right(x1, 1)
    x3 = x3 ^ x2 ^ ((x0 << 3) & 0xFFFFFFFF)
    x1 = x1 ^ x0 ^ x2
    x2 = _rotate_right(x2, 3)
    x0 = _rotate_right(x0, 13)
    return [x0, x1, x2, x3]


class Serpent:
    """Serpent 128-bit block cipher."""

    ROUNDS = 32

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("Serpent key must be 16, 24, or 32 bytes")
        self.subkeys = self._key_schedule(key)

    def _key_schedule(self, key: bytes):
        # Pad key to 256 bits
        k = list(key) + ([0] * (32 - len(key)))
        if len(key) < 32:
            k[len(key)] = 1
        # Convert to 8 words of 32 bits
        w = [int.from_bytes(bytes(k[i*4:(i+1)*4]), 'little') for i in range(8)]
        # Expand to 132 prekey words
        pre = list(w)
        for i in range(8, 140):
            pre.append(_rotate_left(
                pre[i-8] ^ pre[i-5] ^ pre[i-3] ^ pre[i-1] ^ PHI ^ (i - 8),
                11
            ))
        # Apply S-boxes to get 33 round keys (132 words = 33 × 4)
        subkeys = []
        for i in range(33):
            chunk = pre[4*i:4*i+4]
            sbox_num = (32 - i) % 8
            sk = _apply_sbox(chunk, sbox_num)
            subkeys.append(sk)
        return subkeys

    def encrypt(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")
        state = _to_words(block)
        # XOR with first subkey
        state = [state[i] ^ self.subkeys[0][i] for i in range(4)]
        for r in range(1, self.ROUNDS):
            state = _apply_sbox(state, r % 8)
            state = _linear_transform(state)
            state = [state[i] ^ self.subkeys[r][i] for i in range(4)]
        # Final round (no linear transform)
        state = _apply_sbox(state, 0)
        state = [state[i] ^ self.subkeys[self.ROUNDS][i] for i in range(4)]
        return _from_words(state)

    def decrypt(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")
        state = _to_words(block)
        state = [state[i] ^ self.subkeys[self.ROUNDS][i] for i in range(4)]
        state = _apply_sbox_inv(state, 0)
        for r in range(self.ROUNDS - 1, 0, -1):
            state = [state[i] ^ self.subkeys[r][i] for i in range(4)]
            state = _linear_transform_inv(state)
            state = _apply_sbox_inv(state, r % 8)
        state = [state[i] ^ self.subkeys[0][i] for i in range(4)]
        return _from_words(state)

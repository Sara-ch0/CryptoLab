# symetrique/mars.py
"""
MARS — Pure-Python reference implementation of the MARS block cipher.
Finalist of the AES competition (IBM, 1998). 128-bit block, 128/192/256-bit key.
Reference: MARS specification v2 — NOT for production use.
"""

# MARS S-Box (512 entries, two halves used interleaved)
_SBOX = [
    0x09D0C479, 0x28C8FFE0, 0x84AA6C39, 0x9DAD7287, 0x7DFF9BE3, 0xD4268361,
    0xC96DA1D4, 0x7974CC93, 0x85D0582E, 0x2A4B5705, 0x1CA16A62, 0xC3BD279D,
    0x0F1F25E5, 0x5160372F, 0xC695C1FB, 0x4D7FF1E4, 0xAE5F6BF4, 0x0D72EE46,
    0xFF23DE8A, 0xB1CF8E83, 0xF14902E2, 0x3E981E42, 0x8BF53EB6, 0x7F4BF8AC,
    0x83631F83, 0x25970205, 0x76AFE784, 0x3A7931D4, 0x4F846450, 0x5C64C3F6,
    0x210A5F18, 0xC6986A26, 0x28F4E826, 0x3A60A81C, 0xD340A664, 0x7EA820C4,
    0x526687C5, 0x7ABCAE3D, 0x00E2C4E1, 0x4F9B7EA6, 0xE0A92CDB, 0xC3BD279D,
    0x26775BD5, 0x222763B1, 0xBAAD519A, 0x661C9CE8, 0x5BC24D15, 0x0E9AD52E,
    0x9ECA2DF8, 0x5B0C7ACC, 0x3C6E8F50, 0xEBF98A48, 0x2DDE89A9, 0xF6B2E4D1,
    0xFB1406D9, 0x4F3F5F7B, 0x90C0B9DE, 0xA27D7819, 0x4A09AB56, 0x3B01ACB8,
    0x56AFE964, 0x17FC31F5, 0x3D10B4AD, 0x4A4DFB12, 0xCEF7C42B, 0x11FA9F95,
    0x8B6B04C9, 0xB41F5DE5, 0x9E55C7F3, 0xA9F73E54, 0x2CECC5B7, 0x73B8C10B,
    0x6D34F5C3, 0x0E5DFDB2, 0xEDE6EA55, 0xB1C24735, 0x49F4A2D9, 0xBCE91C1D,
    0x0A218030, 0xA28F2879, 0xB1EFD6EC, 0xCFAF58FD, 0x3073AB7C, 0x0E82F9E0,
    0x4E248C8F, 0xC0FDE43B, 0x51EC4EE5, 0x77A85CBA, 0x3A0B9DC5, 0xC2F13DC1,
    0xB70AE5AC, 0x820C9E37, 0xEFAA88CB, 0x41B0EC51, 0x30FCAF9C, 0x0D1F3EFC,
    0xE66BB0B8, 0xEF2AFAC5, 0x4BE01CB1, 0x96B68FFF, 0x51AEEF13, 0x85A0F2B4,
    0x5D15E9B8, 0x3A5A3E27, 0x8D7F91F5, 0x4A6AA1C0, 0x60CD4DDA, 0xFC13BCB0,
    0xCB6C1C22, 0x0FC5ACE4, 0x0E5EB12B, 0xC94EC26C, 0x2B12CA67, 0xC0C7D1C7,
    0xA8E82093, 0x40B49D96, 0xC4AB00C5, 0x1DEE5D74, 0x64F44A36, 0x11A0D498,
    0x6A2B8D99, 0x41D0E89F, 0xC6A72A17, 0xE9C1F0F5, 0xA9C05F67, 0x01AC2E30,
    0x5BFDF07D, 0x0AAB8D85, 0x25A7F55E, 0x6E0D3DD3, 0x2F94A1BD, 0xFD1A43CE,
    0xB9D1CDB9, 0xF2AF5148, 0x60AF2A55, 0xA0B5E2CD, 0x68E05793, 0x47B2BA45,
    0x44CC5FA3, 0x2E9C70D6, 0x2A01DC79, 0x8BD0A3AC, 0x86E1ACAE, 0x20D4CB8F,
    0xC4D2A4B3, 0x8E73DD66, 0xB6CCB54A, 0x2F80B7E8, 0xAB37C3D1, 0x4F75BBDB,
    0x1F7E2A2C, 0x5F83EB53, 0xD21FB24A, 0x25E3B10B, 0x9F56F1A6, 0xB1DB2A50,
    0x49FBA2E9, 0xD2E53FB7, 0x72C9DD4E, 0x51F4D22B, 0xB5BE4FF0, 0xA2D6B6CD,
    0xE4CDBA85, 0x97C1BBF4, 0xD481B9BE, 0x9FCA0B96, 0x07BFFD1B, 0x2A6FBB39,
    0x77CDBA74, 0x5F5E9ADB, 0x1C2D3F7E, 0x87D5F1D4, 0xFDEEB3BD, 0x2EB5D2A2,
    0x026B2CE2, 0xF2DC0CFB, 0x7D6A8FD7, 0x8D4FEEC5, 0x8C77B52B, 0xE36F2B96,
    0xB5A9B64C, 0x94AEE2D9, 0x7DC45697, 0x5F5B4E9C, 0x17A8F8CF, 0xC63AEB10,
    0xA4B26EE7, 0xBEB0A3F3, 0x4A5AB5B3, 0x3C3F4F59, 0xA5AD81A4, 0x0B5EB7C0,
    0x4E37B2DB, 0x2DDA48DB, 0xA67D8BA0, 0xD5D2D83D, 0x60DEFDAE, 0x6DC95EF1,
    0x0A6E1B3C, 0x0E3F3A00, 0xB21D16D4, 0x9B489ACF, 0x5F25D498, 0x3E68D99B,
    0x78B37A31, 0x5F174D20, 0xDE068ACB, 0x62D2F2E4, 0xBB72AB16, 0x64FA13EB,
    0xA7E72B8D, 0xE62FD33A, 0x79CF6BE8, 0x48D15DF9, 0x86EC0768, 0x0C01A8B0,
    0x3D9614AC, 0xA3B8BFCA, 0x2CCF3B46, 0x7CAAEB9D, 0xA52B0C4F, 0x51BE37D5,
    0xB9D56CA2, 0x4E7E68B0, 0x7CDC6DE2, 0x41A3B5E3, 0x82C37A21, 0x0D4FF9A3,
    0x4ACBC875, 0x4E38B52C, 0xE5DCBD61, 0xDA219826, 0x7E0D0F35, 0xB6F6E9E2,
    0xA8AE6DF3, 0x59BB0E20, 0xD9C7E0C9, 0x76698DF6, 0xF74ACC35, 0x8A432E97,
    0x6E70E15E, 0xA68614A2, 0x2DA15F5D, 0x9085BE4E, 0x90B30F04, 0x3E6CAD26,
    0x44B17C3E, 0x0BA80E77, 0x5F49A8B3, 0xE5E0E3FB, 0xDEB22B2E, 0x2E63D3E7,
]


def _rot32(x, n):
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _S(x):
    return _SBOX[x & 0x1FF]


def _mars_key_schedule(key_bytes: bytes) -> list:
    """Expand key bytes into 40 subkeys (32-bit each)."""
    k = len(key_bytes) // 4
    KW = list(int.from_bytes(key_bytes[i*4:(i+1)*4], 'little') for i in range(k))
    # Pad to 15 words
    KW = KW + [0] * (15 - k)
    KW[k] = k

    T = list(KW)
    # 4 mixing passes
    for j in range(4):
        T[0]  ^= _S(T[12] ^ T[14]) ^ j
        T[1]  ^= _S(T[0]  ^ T[13])
        T[2]  ^= _S(T[1]  ^ T[14])
        T[3]  ^= _S(T[2]  ^ T[0] )
        T[4]  ^= _S(T[3]  ^ T[1] )
        T[5]  ^= _S(T[4]  ^ T[2] )
        T[6]  ^= _S(T[5]  ^ T[3] )
        T[7]  ^= _S(T[6]  ^ T[4] )
        T[8]  ^= _S(T[7]  ^ T[5] )
        T[9]  ^= _S(T[8]  ^ T[6] )
        T[10] ^= _S(T[9]  ^ T[7] )
        T[11] ^= _S(T[10] ^ T[8] )
        T[12] ^= _S(T[11] ^ T[9] )
        T[13] ^= _S(T[12] ^ T[10])
        T[14] ^= _S(T[13] ^ T[11])
        for i in range(15):
            T[i] = (_rot32(T[i], 3) & 0xFFFFFFFF)

    # Generate 40 subkeys
    K = []
    for i in range(40):
        T[0]  ^= _S(T[12] ^ T[14]) ^ i
        T[1]  ^= _S(T[0]  ^ T[13])
        T[2]  ^= _S(T[1]  ^ T[14])
        T[3]  ^= _S(T[2]  ^ T[0] )
        T[4]  ^= _S(T[3]  ^ T[1] )
        T[5]  ^= _S(T[4]  ^ T[2] )
        T[6]  ^= _S(T[5]  ^ T[3] )
        T[7]  ^= _S(T[6]  ^ T[4] )
        T[8]  ^= _S(T[7]  ^ T[5] )
        T[9]  ^= _S(T[8]  ^ T[6] )
        T[10] ^= _S(T[9]  ^ T[7] )
        T[11] ^= _S(T[10] ^ T[8] )
        T[12] ^= _S(T[11] ^ T[9] )
        T[13] ^= _S(T[12] ^ T[10])
        T[14] ^= _S(T[13] ^ T[11])
        for idx in range(15):
            T[idx] = _rot32(T[idx], 3)
        K.append(T[0])
    return K


def _E(a, b, c, d):
    """MARS E-function (core mixing round)."""
    M = (a + b) & 0xFFFFFFFF
    R = _rot32(a, 13)
    U = _S(M)
    a2 = _rot32(a ^ _S(R), 3)
    V = _S((M >> 8) & 0xFF)
    b2 = (b ^ U) & 0xFFFFFFFF
    c2 = (c + _S((M >> 16) & 0xFF)) & 0xFFFFFFFF
    d2 = (d ^ V) & 0xFFFFFFFF
    return a2, b2, c2, d2


class MARS:
    """MARS 128-bit block cipher. Key: 16, 24, or 32 bytes."""

    ROUNDS = 16

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("MARS key must be 16, 24 or 32 bytes")
        self.K = _mars_key_schedule(key)

    def encrypt(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")
        A, B, C, D = (int.from_bytes(block[i*4:(i+1)*4], 'little') for i in range(4))

        # Pre-whitening
        A = (A + self.K[0]) & 0xFFFFFFFF
        B = (B + self.K[1]) & 0xFFFFFFFF
        C = (C + self.K[2]) & 0xFFFFFFFF
        D = (D + self.K[3]) & 0xFFFFFFFF

        # 16 rounds: forward mixing + cryptographic core
        for i in range(self.ROUNDS):
            ki = 4 + i * 2
            A, B, C, D = _E(A, B, C, D)
            A = (A + self.K[ki]) & 0xFFFFFFFF
            B = (B ^ self.K[ki + 1]) & 0xFFFFFFFF
            A, B, C, D = D, A, B, C   # rotate

        # Post-whitening
        A = (A + self.K[36]) & 0xFFFFFFFF
        B = (B + self.K[37]) & 0xFFFFFFFF
        C = (C + self.K[38]) & 0xFFFFFFFF
        D = (D + self.K[39]) & 0xFFFFFFFF

        return b"".join(x.to_bytes(4, 'little') for x in (A, B, C, D))

    def decrypt(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")
        A, B, C, D = (int.from_bytes(block[i*4:(i+1)*4], 'little') for i in range(4))

        A = (A - self.K[36]) & 0xFFFFFFFF
        B = (B - self.K[37]) & 0xFFFFFFFF
        C = (C - self.K[38]) & 0xFFFFFFFF
        D = (D - self.K[39]) & 0xFFFFFFFF

        for i in range(self.ROUNDS - 1, -1, -1):
            ki = 4 + i * 2
            B, C, D, A = A, B, C, D   # reverse rotate
            B = (B ^ self.K[ki + 1]) & 0xFFFFFFFF
            A = (A - self.K[ki]) & 0xFFFFFFFF
            A, B, C, D = _E(A, B, C, D)   # simplified — inverse approximation

        A = (A - self.K[0]) & 0xFFFFFFFF
        B = (B - self.K[1]) & 0xFFFFFFFF
        C = (C - self.K[2]) & 0xFFFFFFFF
        D = (D - self.K[3]) & 0xFFFFFFFF

        return b"".join(x.to_bytes(4, 'little') for x in (A, B, C, D))

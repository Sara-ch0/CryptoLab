import sys
sys.path.insert(0, '.')

# 1. Test MARS
print('Testing MARS cipher...')
from symetrique.mars import MARS
key = bytes(range(16))
block = b'A' * 16
m = MARS(key)
enc = m.encrypt(block)
print('  MARS encrypt:', enc.hex()[:20], '...')

# 2. Test MARS in benchmark
print('Testing benchmark with MARS (10 iter)...')
from symetrique.logic import SymmetricLogic
results = SymmetricLogic.aes_finalists_benchmark('Test', 10)
for r in results:
    t_str = f"{r['time_ms']:.3f} ms" if r['time_ms'] else 'N/A'
    print(f"  {r['name']:<20} {t_str:<14} {r['status']}")

# 3. Verify name changed in GUI source
print()
print('Checking name in GUI...')
with open('gui/interface.py', encoding='utf-8') as f:
    src = f.read()
assert 'self.title("CryptoLab")' in src, 'Title not updated!'
assert 'CryptoLab Pro v4.0' not in src, 'Old name still present!'
assert '_build_bluetooth' in src, 'Bluetooth tab missing!'
assert 'SIMULER LA CONNEXION' in src, 'Bluetooth button missing!'
print('  Title: CryptoLab OK')
print('  Old name removed: OK')
print('  Bluetooth tab present: OK')

assert 'elgamal_sig_sign' in src
assert 'ELGAMAL SIG' in src
print('  ElGamal Sig tab: OK')

print()
print('ALL 4 CHANGES VERIFIED OK')

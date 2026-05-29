"""
============================================================
  PERBANDINGAN KRIPTOGRAFI SIMETRIS DAN ASIMETRIS
  Simetris  : AES (via Fernet)
  Asimetris : RSA (2048-bit)
============================================================
"""

import time
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

# ============================================================
# INPUT PESAN
# ============================================================
print("============================================================")
print("   PROGRAM KRIPTOGRAFI SIMETRIS & ASIMETRIS")
print("============================================================")
pesan = input("\nMasukkan pesan yang akan dienkripsi: ")
pesan_bytes = pesan.encode('utf-8')

print(f"\nPesan    : {pesan}")
print(f"Panjang  : {len(pesan_bytes)} bytes")

# ============================================================
# 1. KRIPTOGRAFI SIMETRIS — AES via FERNET
# ============================================================
print("\n------------------------------------------------------------")
print("  [1] KRIPTOGRAFI SIMETRIS — AES (Fernet)")
print("------------------------------------------------------------")

# Generate Key
start = time.perf_counter()
kunci_simetris = Fernet.generate_key()
waktu_keygen_sym = (time.perf_counter() - start) * 1000
fernet = Fernet(kunci_simetris)

print(f"\nKunci              : {kunci_simetris.decode()}")
print(f"Waktu Generate Key : {waktu_keygen_sym:.4f} ms")

# Enkripsi
start = time.perf_counter()
ciphertext_sym = fernet.encrypt(pesan_bytes)
waktu_enc_sym = (time.perf_counter() - start) * 1000

print(f"\nCiphertext         : {ciphertext_sym.decode()}")
print(f"Ukuran Ciphertext  : {len(ciphertext_sym)} bytes")
print(f"Waktu Enkripsi     : {waktu_enc_sym:.4f} ms")

# Dekripsi
start = time.perf_counter()
plaintext_sym = fernet.decrypt(ciphertext_sym)
waktu_dec_sym = (time.perf_counter() - start) * 1000

print(f"\nHasil Dekripsi     : {plaintext_sym.decode()}")
print(f"Waktu Dekripsi     : {waktu_dec_sym:.4f} ms")
print(f"Status             : {'BERHASIL' if plaintext_sym == pesan_bytes else 'GAGAL'}")

# ============================================================
# 2. KRIPTOGRAFI ASIMETRIS — RSA 2048-bit
# ============================================================
print("\n------------------------------------------------------------")
print("  [2] KRIPTOGRAFI ASIMETRIS — RSA (2048-bit)")
print("------------------------------------------------------------")

# Generate Key Pair
start = time.perf_counter()
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend()
)
public_key = private_key.public_key()
waktu_keygen_asym = (time.perf_counter() - start) * 1000

print(f"\nKey Pair RSA 2048-bit berhasil dibuat")
print(f"Waktu Generate Key : {waktu_keygen_asym:.4f} ms")
print(f"Public Key         : digunakan untuk enkripsi")
print(f"Private Key        : digunakan untuk dekripsi")

# Enkripsi
start = time.perf_counter()
ciphertext_asym = public_key.encrypt(
    pesan_bytes,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
waktu_enc_asym = (time.perf_counter() - start) * 1000

print(f"\nCiphertext (hex)   : {ciphertext_asym.hex()[:72]}...")
print(f"Ukuran Ciphertext  : {len(ciphertext_asym)} bytes")
print(f"Waktu Enkripsi     : {waktu_enc_asym:.4f} ms")

# Dekripsi
start = time.perf_counter()
plaintext_asym = private_key.decrypt(
    ciphertext_asym,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
waktu_dec_asym = (time.perf_counter() - start) * 1000

print(f"\nHasil Dekripsi     : {plaintext_asym.decode()}")
print(f"Waktu Dekripsi     : {waktu_dec_asym:.4f} ms")
print(f"Status             : {'BERHASIL' if plaintext_asym == pesan_bytes else 'GAGAL'}")

print("\n============================================================")
print("  SELESAI")
print("============================================================\n")
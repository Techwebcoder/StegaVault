from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
import hashlib

# ================= CONFIG =================
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32
PBKDF2_ITERS = 300_000

# ================= INTERNAL =================
def _vault_material(file_pw, master_pw, image_hash):
    """
    Combines all 3 locks into ONE irreversible material
    """
    combo = f"{file_pw}::{master_pw}::{image_hash}"
    return hashlib.sha3_256(combo.encode()).digest()  # 🔥 SHA-3

def _derive_key(material, salt):
    return PBKDF2(
        material,
        salt,
        dkLen=KEY_SIZE,
        count=PBKDF2_ITERS,
        hmac_hash_module=SHA256  # ✅ FIXED
    )

def _vault_seal(ciphertext):
    """
    Tamper-detection fingerprint
    """
    return hashlib.blake2b(ciphertext, digest_size=16).digest()

# ================= ENCRYPT =================
def encrypt_file(input_path, output_path,
                 file_password, master_password, image_hash):

    with open(input_path, "rb") as f:
        plaintext = f.read()

    # ---- STEP 1: Derive key ----
    salt = get_random_bytes(SALT_SIZE)
    material = _vault_material(file_password, master_password, image_hash)
    key = _derive_key(material, salt)

    # ---- STEP 2: Encrypt ----
    cipher = ChaCha20_Poly1305.new(key=key)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    # ---- STEP 3: Vault seal ----
    seal = _vault_seal(ciphertext)

    # ---- STEP 4: Write vault file ----
    with open(output_path, "wb") as f:
        f.write(b"SVLT")              # Magic header
        f.write(salt)
        f.write(cipher.nonce)
        f.write(tag)
        f.write(seal)
        f.write(ciphertext)

# ================= DECRYPT =================
def decrypt_file(input_path,
                 file_password, master_password, image_hash):

    with open(input_path, "rb") as f:
        if f.read(4) != b"SVLT":
            raise ValueError("Invalid vault file")

        salt = f.read(SALT_SIZE)
        nonce = f.read(NONCE_SIZE)
        tag = f.read(TAG_SIZE)
        seal = f.read(16)
        ciphertext = f.read()

    # ---- STEP 1: Verify integrity ----
    if _vault_seal(ciphertext) != seal:
        raise ValueError("Vault integrity compromised")

    # ---- STEP 2: Re-derive key ----
    material = _vault_material(file_password, master_password, image_hash)
    key = _derive_key(material, salt)

    # ---- STEP 3: Decrypt ----
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

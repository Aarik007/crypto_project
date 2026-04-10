# =============================================================================
# crypto_tool.py — Python Cryptography Toolkit
# A beginner-friendly, modular cryptography demo for semester projects.
# =============================================================================

import os
import hmac
import hashlib
import base64
import json

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

import bcrypt
import zxcvbn


# =============================================================================
# 1. AES-GCM ENCRYPTION / DECRYPTION
# =============================================================================

def aes_generate_key() -> bytes:
    """Generate a random 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def aes_encrypt(key: bytes, plaintext: str) -> dict:
    """
    Encrypt a plaintext string using AES-GCM.

    Returns a dict with base64-encoded nonce and ciphertext.
    """
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)                          # 96-bit nonce (recommended for GCM)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return {
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }


def aes_decrypt(key: bytes, encrypted: dict) -> str:
    """
    Decrypt AES-GCM ciphertext back to a plaintext string.

    Expects the dict returned by aes_encrypt().
    """
    aesgcm = AESGCM(key)
    nonce = base64.b64decode(encrypted["nonce"])
    ciphertext = base64.b64decode(encrypted["ciphertext"])
    return aesgcm.decrypt(nonce, ciphertext, None).decode()


# =============================================================================
# 2. RSA KEY GENERATION, ENCRYPTION & DECRYPTION
# =============================================================================

def rsa_generate_keypair():
    """
    Generate a 2048-bit RSA private/public key pair.

    Returns (private_key, public_key) objects.
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key


def rsa_encrypt(public_key, plaintext: str) -> bytes:
    """Encrypt a short message with an RSA public key using OAEP padding."""
    return public_key.encrypt(
        plaintext.encode(),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def rsa_decrypt(private_key, ciphertext: bytes) -> str:
    """Decrypt RSA-OAEP ciphertext using the RSA private key."""
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    ).decode()


def rsa_export_public_key(public_key) -> str:
    """Export a public key as a PEM string (useful for sharing/storage)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


# =============================================================================
# 3. DIGITAL SIGNATURES (RSA + SHA-256)
# =============================================================================

def rsa_sign(private_key, message: str) -> bytes:
    """
    Sign a message with an RSA private key using PSS padding + SHA-256.

    Returns the raw signature bytes.
    """
    return private_key.sign(
        message.encode(),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def rsa_verify(public_key, message: str, signature: bytes) -> bool:
    """
    Verify an RSA signature against a message and public key.

    Returns True if valid, False if tampered or invalid.
    """
    try:
        public_key.verify(
            signature,
            message.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


# =============================================================================
# 4. HMAC GENERATION & VERIFICATION
# =============================================================================

def hmac_generate(secret_key: bytes, message: str) -> str:
    """
    Generate an HMAC-SHA256 tag for a message using a shared secret key.

    Returns a hex string of the MAC.
    """
    mac = hmac.new(secret_key, message.encode(), hashlib.sha256)
    return mac.hexdigest()


def hmac_verify(secret_key: bytes, message: str, expected_mac: str) -> bool:
    """
    Verify an HMAC tag in constant time (safe against timing attacks).

    Returns True if the MAC matches, False otherwise.
    """
    actual_mac = hmac_generate(secret_key, message)
    return hmac.compare_digest(actual_mac, expected_mac)


# =============================================================================
# 5. FILE HASHING & INTEGRITY CHECK (SHA-256)
# =============================================================================

def sha256_hash_file(filepath: str) -> str:
    """
    Compute the SHA-256 hash of a file.

    Reads in chunks to handle large files efficiently.
    Returns the hex digest string.
    """
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def check_file_integrity(filepath: str, expected_hash: str) -> bool:
    """
    Compare the current SHA-256 hash of a file against a known-good hash.

    Returns True if the file is unchanged, False if it has been modified.
    """
    return sha256_hash_file(filepath) == expected_hash


# =============================================================================
# 6. PASSWORD STRENGTH CHECKER (zxcvbn)
# =============================================================================

def check_password_strength(password: str) -> dict:
    """
    Evaluate password strength using the zxcvbn algorithm.

    Returns a summary dict with score (0–4), label, and feedback tips.
    Scores: 0 = Very Weak, 1 = Weak, 2 = Fair, 3 = Strong, 4 = Very Strong
    """
    result = zxcvbn.zxcvbn(password)
    labels = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]
    score = result["score"]
    return {
        "password": password,
        "score": score,
        "strength": labels[score],
        "crack_time": result["crack_times_display"]["offline_slow_hashing_1e4_per_second"],
        "suggestions": result["feedback"]["suggestions"],
        "warning": result["feedback"].get("warning", "")
    }


# =============================================================================
# 7. PASSWORD HASHING & VERIFICATION (bcrypt)
# =============================================================================

def bcrypt_hash_password(password: str) -> str:
    """
    Hash a password using bcrypt with a random salt (work factor = 12).

    Returns the hashed password as a string for storage.
    """
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode(), salt)
    return hashed.decode()


def bcrypt_verify_password(password: str, hashed: str) -> bool:
    """
    Verify a plaintext password against a stored bcrypt hash.

    Returns True if it matches, False otherwise.
    """
    return bcrypt.checkpw(password.encode(), hashed.encode())


# =============================================================================
# HELPER: Pretty section printer
# =============================================================================

def section(title: str):
    width = 60
    print("\n" + "=" * width)
    print(f"  {title}")
    print("=" * width)


# =============================================================================
# MAIN — Demonstrates all features
# =============================================================================

def main():
    print("\n" + "#" * 60)
    print("#     Python Cryptography Toolkit — Demo Run             #")
    print("#" * 60)

    # ── 1. AES-GCM ──────────────────────────────────────────────
    section("1. AES-GCM Encryption / Decryption")

    aes_key = aes_generate_key()
    message = "Hello, this is a secret message!"
    print(f"  Original : {message}")

    encrypted = aes_encrypt(aes_key, message)
    print(f"  Nonce    : {encrypted['nonce'][:20]}...")
    print(f"  Ciphertext: {encrypted['ciphertext'][:30]}...")

    decrypted = aes_decrypt(aes_key, encrypted)
    print(f"  Decrypted: {decrypted}")
    print(f"  Match    : {message == decrypted}")

    # ── 2. RSA Encryption / Decryption ──────────────────────────
    section("2. RSA Encryption / Decryption")

    rsa_private, rsa_public = rsa_generate_keypair()
    short_msg = "RSA secret payload"
    print(f"  Original : {short_msg}")

    rsa_cipher = rsa_encrypt(rsa_public, short_msg)
    print(f"  Encrypted: {base64.b64encode(rsa_cipher).decode()[:40]}...")

    rsa_plain = rsa_decrypt(rsa_private, rsa_cipher)
    print(f"  Decrypted: {rsa_plain}")
    print(f"  Match    : {short_msg == rsa_plain}")

    pem = rsa_export_public_key(rsa_public)
    print(f"  Public Key (PEM):\n{pem.strip()[:100]}...")

    # ── 3. Digital Signature ─────────────────────────────────────
    section("3. Digital Signatures (RSA + SHA-256)")

    doc = "I agree to the terms and conditions."
    signature = rsa_sign(rsa_private, doc)
    print(f"  Document : {doc}")
    print(f"  Signature: {base64.b64encode(signature).decode()[:40]}...")

    valid = rsa_verify(rsa_public, doc, signature)
    print(f"  Valid signature     : {valid}")

    tampered = rsa_verify(rsa_public, doc + " [tampered]", signature)
    print(f"  Tampered signature  : {tampered}")

    # ── 4. HMAC ──────────────────────────────────────────────────
    section("4. HMAC Generation & Verification")

    hmac_key = os.urandom(32)
    api_payload = '{"user": "alice", "action": "transfer", "amount": 500}'
    tag = hmac_generate(hmac_key, api_payload)
    print(f"  Payload  : {api_payload}")
    print(f"  HMAC tag : {tag}")

    ok = hmac_verify(hmac_key, api_payload, tag)
    print(f"  Verified (correct)  : {ok}")

    fail = hmac_verify(hmac_key, api_payload + " ", tag)
    print(f"  Verified (modified) : {fail}")

    # ── 5. File Hashing ──────────────────────────────────────────
    section("5. SHA-256 File Hashing & Integrity Check")

    sample_path = "sample_files/sample.txt"
    file_hash = sha256_hash_file(sample_path)
    print(f"  File     : {sample_path}")
    print(f"  SHA-256  : {file_hash}")

    intact = check_file_integrity(sample_path, file_hash)
    print(f"  Integrity (original) : {intact}")

    # Simulate tampering by appending a byte
    with open(sample_path, "ab") as f:
        f.write(b"X")
    tampered_check = check_file_integrity(sample_path, file_hash)
    print(f"  Integrity (tampered) : {tampered_check}")

    # Restore the file
    with open(sample_path, "rb") as f:
        content = f.read()
    with open(sample_path, "wb") as f:
        f.write(content[:-1])

    # ── 6. Password Strength ─────────────────────────────────────
    section("6. Password Strength Checker (zxcvbn)")

    passwords = ["123456", "Summer2024!", "xK#9!mP$vQ2@nL8z"]
    for pw in passwords:
        result = check_password_strength(pw)
        print(f"\n  Password : {result['password']}")
        print(f"  Score    : {result['score']}/4 — {result['strength']}")
        print(f"  Crack time (slow hash): {result['crack_time']}")
        if result["warning"]:
            print(f"  Warning  : {result['warning']}")
        if result["suggestions"]:
            print(f"  Tip      : {result['suggestions'][0]}")

    # ── 7. Password Hashing ──────────────────────────────────────
    section("7. Password Hashing & Verification (bcrypt)")

    raw_password = "MyS3cur3P@ssword!"
    print(f"  Password  : {raw_password}")

    hashed_pw = bcrypt_hash_password(raw_password)
    print(f"  Bcrypt hash: {hashed_pw}")

    match = bcrypt_verify_password(raw_password, hashed_pw)
    print(f"  Verify (correct)  : {match}")

    wrong = bcrypt_verify_password("wrongpassword", hashed_pw)
    print(f"  Verify (wrong)    : {wrong}")

    print("\n" + "#" * 60)
    print("#     All demos completed successfully!                  #")
    print("#" * 60 + "\n")


if __name__ == "__main__":
    main()

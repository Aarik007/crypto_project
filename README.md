# Python Cryptography Toolkit

A beginner-friendly, modular cryptography toolkit built with Python.  
Demonstrates seven core security concepts in a single, well-organized script.

---

## Features

| # | Feature | Library used |
|---|---------|-------------|
| 1 | **AES-GCM encryption & decryption** | `cryptography` (AESGCM) |
| 2 | **RSA key generation, encryption & decryption** | `cryptography` (RSA + OAEP) |
| 3 | **Digital signatures** (sign & verify) | `cryptography` (RSA + PSS) |
| 4 | **HMAC generation & verification** | `hmac`, `hashlib` (stdlib) |
| 5 | **SHA-256 file hashing & integrity check** | `hashlib` (stdlib) |
| 6 | **Password strength checker** | `zxcvbn` |
| 7 | **Password hashing & verification** | `bcrypt` |

---

## Project Structure

```
crypto-project/
├── crypto_tool.py       # Main file — all features live here
├── requirements.txt     # Python dependencies
├── README.md            # This file
└── sample_files/
    └── sample.txt       # Test file used for hashing demo
```

---

## How to Run

### 1. Create and activate a virtual environment (recommended)

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the toolkit

```bash
python crypto_tool.py
```

You will see a step-by-step demo of all seven features printed to the terminal.

---

## Notes

- All cryptographic operations use industry-standard algorithms (AES-256-GCM, RSA-2048, SHA-256, bcrypt with cost factor 12).
- No data is written to disk except for the temporary tampering simulation on `sample_files/sample.txt` (automatically restored after the demo).
- This project is intended for educational purposes.

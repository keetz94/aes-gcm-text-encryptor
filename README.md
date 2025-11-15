# AES-GCM Text Encryption Tool

A simple GUI-based encryption tool that allows you to encrypt and decrypt text using AES-256-GCM. The application derives a secure key from a user-provided password using PBKDF2-HMAC-SHA256 and handles salt, nonce, and authentication tags automatically.

## Description
A lightweight Tkinter application for securely encrypting and decrypting text using AES-GCM.

## Features
- AES-256-GCM encryption
- PBKDF2 key derivation
- Random salt & nonce generation for each operation
- Simple, clean GUI interface
- Error handling for invalid keys or corrupt data

## Requirements
- Python 3.10+
- `cryptography` library

Install dependencies:

```
pip install cryptography
```

## How to Run
```
python gizli_sifre.py
```

## File Structure
```
gizli_sifre.py
README.md
```

## License
MIT


# AES Implementation 🔐

The primary objective of this project is the development of an **AES (Advanced Encryption Standard)** encryption and decryption implementation: a practical software implementation utilizing the Python programming language. This project aims to translate the theoretical mechanics of symmetric block cipher cryptography into a clear, functional software architecture. 💻

In addition to encrypting and decrypting data, the goal is to show how key handling, block/cipher operations, and encoding/formatting steps come together into a structured cryptographic workflow. 🖱️

---

## Why AES?

When you send private messages, store sensitive files, or protect data at rest, plaintext information can be read by anyone who gains access to it. **Symmetric encryption** solves this by using a secret key to scramble readable data (**plaintext**) into unreadable **ciphertext**, and then unscramble it back using the key.

**AES (Advanced Encryption Standard)** is a widely used symmetric block cipher standard. This repository (`AES_Implementation.py`) demonstrates how AES encryption and decryption work in Python so someone learning cryptography or reviewing the codebase can follow the process step by step.

---

## Repository Contents

* `AES_Implementation.py` — Main Python script implementing the AES encryption/decryption workflow.

---

## How the Concepts Fit Together

* **Plaintext & Secret Key:** Takes input data and a cryptographic key (adjusting key size/formatting to match the AES mode or key-schedule logic used in `AES_Implementation.py`).
* **Encryption & Decryption Flow:** Applies block-level cryptographic transformations to turn plaintext into ciphertext and reverse the process back into readable output.
* **Practical Code Structure:** Keeps the implementation self-contained in Python so you can run, inspect, and experiment with how inputs and outputs behave.

---

## Requirements

* **Runtime:** Python 3 installed on your machine (`python3 --version`).
* **Libraries:** Any standard library modules or third-party packages imported at the top of `AES_Implementation.py`

---

## Running the Script

```bash
python3 AES_Implementation.py
```
This script requires interactive input when run: it prompts you to choose 1 (Encryption) or 2 (Decryption), enter the plaintext or hex ciphertext, and enter the key

---

## Scope & Limitations

Educational / Reference Implementation: Meant for learning and demonstrating AES concepts rather than acting as a audited, production-grade security library on its own.

Key & Input Handling: Always review how keys, initialization vectors/nonces (if used), and padding are handled in your script; reusing keys or weak key management undermines security in real applications.

---

## Disclaimer

This project is provided for educational and learning purposes. Do not rely on unreviewed custom or experimental cryptographic code to protect sensitive production or real-world data without using well-vetted cryptographic libraries and proper key management practices.

---

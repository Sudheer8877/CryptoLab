# CryptoLab 🔐
![CryptoLab Banner](assets/banner.png)
## 🌐 Live Demo

Try CryptoLab online:

**[Launch CryptoLab](https://cryptolab-by-sudheer.streamlit.app/)**
**A Python-based Cryptography Toolkit built with Streamlit.**

CryptoLab is an interactive cryptography application that provides tools for hashing, encryption, decryption, and message authentication through a simple web interface.

## 🚀 Features

### 1. Hashing
- SHA-256
- SHA-384
- SHA-512
- Text and file hashing

### 2. AES Encryption
- AES-128, AES-192 and AES-256
- AES-GCM authenticated encryption
- AES-CBC with HMAC authentication
- Educational modes: ECB, CTR, CFB and OFB
- Base64, Hex and UTF-8 key formats

### 3. RSA Encryption
- RSA key generation (2048, 3072 and 4096 bits)
- RSA-OAEP encryption and decryption
- SHA-256 padding

### 4. ECC Encryption
- Elliptic Curve Cryptography
- P-256, P-384 and P-521
- ECDH key exchange
- AES-256-GCM encryption

### 5. AES-CMAC
- Message Authentication Code generation
- Authentication tag verification
- AES-128, AES-192 and AES-256 support

## 🛠️ Technology Stack

- Python
- Streamlit
- Cryptography
- Pytest
- Git & GitHub

## 💻 Installation

Clone the repository:

```bash
git clone https://github.com/Sudheer8877/CryptoLab.git
```

Navigate to the project directory:

```bash
cd CryptoSuite
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate the virtual environment (Windows):

```powershell
.venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## ▶️ Run the Application

```bash
python -m streamlit run app.py
```

The application will open in your browser.

## 🧪 Run Tests

```bash
python -m pytest -v
```

## 🔒 Security Notes

- AES-GCM is recommended for authenticated encryption.
- AES-CBC is implemented with HMAC authentication.
- ECB, CTR, CFB and OFB are included for educational purposes and do not provide authentication.
- Keep private keys and secret encryption keys secure.
- Never commit sensitive credentials or private keys to GitHub.

## 👨‍💻 Author

**Sai Sudheer**

GitHub: [@Sudheer8877](https://github.com/Sudheer8877)

---

*CryptoLab – Explore Cryptography Through Code.*
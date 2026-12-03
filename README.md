# 🔐 CryptoLab

![CryptoLab Banner](assets/banner.png)

**A Python-based Cryptography Toolkit built with Streamlit.**

Explore cryptographic algorithms through an interactive web application
featuring hashing, encryption, decryption, key exchange, message
authentication, and digital signatures.

🌐 **Live Demo:** [Launch
CryptoLab](https://cryptolab-by-sudheer.streamlit.app/)

---

## 🏗️ Project Architecture

The following diagram illustrates CryptoLab's application structure and cryptographic workflow.

![CryptoLab Architecture](assets/architecture.png)

---

------------------------------------------------------------------------

## 🚀 Features

### 1. Hashing

-   SHA-256
-   SHA-384
-   SHA-512
-   Text and file hashing

### 2. AES Encryption

-   AES-128, AES-192, and AES-256
-   AES-GCM authenticated encryption
-   AES-CBC with HMAC authentication
-   Educational modes: ECB, CTR, CFB, and OFB
-   Base64, Hexadecimal, and UTF-8 key formats

### 3. RSA Encryption

-   RSA key generation (2048, 3072, and 4096 bits)
-   RSA-OAEP encryption and decryption
-   SHA-256 padding

### 4. ECC Encryption

-   Elliptic Curve Cryptography
-   P-256, P-384, and P-521 curves
-   ECDH key exchange
-   HKDF key derivation
-   AES-256-GCM encryption

### 5. AES-CMAC

-   Message Authentication Code generation
-   Authentication tag verification
-   AES-128, AES-192, and AES-256 support

### 6. Digital Signatures

-   RSA-PSS with SHA-256
-   ECDSA with SHA-256
-   Ed25519 digital signatures
-   Public and private key generation
-   Digital signature creation and verification
-   Base64 and Hexadecimal signature formats

------------------------------------------------------------------------

## 🛠️ Technology Stack

-   Python
-   Streamlit
-   Cryptography
-   Pytest
-   Git and GitHub

------------------------------------------------------------------------

## 💻 Installation

### 1. Clone the repository

``` bash
git clone https://github.com/Sudheer8877/CryptoLab.git
```

### 2. Navigate to the project directory

``` bash
cd CryptoLab
```

### 3. Create a virtual environment

``` bash
python -m venv .venv
```

### 4. Activate the virtual environment

**Windows PowerShell:**

``` powershell
.venv\Scripts\Activate.ps1
```

### 5. Install dependencies

``` bash
python -m pip install -r requirements.txt
```

------------------------------------------------------------------------

## ▶️ Run the Application

``` bash
python -m streamlit run app.py
```

The application will open in your browser.

------------------------------------------------------------------------

## 🧪 Automated Testing

Run the complete test suite:

``` bash
python -m pytest -v
```

**Latest test results:** - 389 tests passed - 0 failed

------------------------------------------------------------------------

## 🔒 Security Notes

-   AES-GCM is recommended for authenticated encryption.
-   AES-CBC is implemented with HMAC authentication.
-   ECB, CTR, CFB, and OFB do not independently provide authentication.
-   Digital signatures help verify message authenticity and integrity.
-   Protect private keys and secret encryption keys.
-   Never commit sensitive credentials or private keys to GitHub.

**Disclaimer:** CryptoLab is an educational cryptography toolkit and is
not a substitute for professionally audited security software.

------------------------------------------------------------------------

## 📌 Project Releases

-   [v1.0.0 -- Initial
    Release](https://github.com/Sudheer8877/CryptoLab/releases)
-   [v1.1.0 -- Digital
    Signatures](https://github.com/Sudheer8877/CryptoLab/releases)

------------------------------------------------------------------------

## 👨‍💻 Author

**Sai Sudheer**

GitHub: [@Sudheer8877](https://github.com/Sudheer8877)

------------------------------------------------------------------------

⭐ If you find CryptoLab useful, consider starring the repository!

**CryptoLab -- Explore Cryptography Through Code.**

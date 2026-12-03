"""Thin wrappers around the `cryptography` library (pyca). NO algorithm is implemented by hand.

Primitives used:
  AES-256-GCM      authenticated encryption of documents / titles / private keys
  RSA-2048 OAEP    wrapping a per-document key (DEK) for each authorised user
  RSA-PSS          digital signature over the plaintext hash (who last wrote it)
  scrypt           password -> key-encryption-key (KEK) for the user's private key
  SHA-256          integrity digests
"""
import os, hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_dek() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)                       # fresh 96-bit nonce per encryption
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)   # raises InvalidTag if modified


def generate_keypair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv, priv.public_key()


def priv_to_der(priv) -> bytes:
    return priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())


def pub_to_der(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_priv(der): return serialization.load_der_private_key(der, password=None)
def load_pub(der): return serialization.load_der_public_key(der)


def _kek(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())


def protect_private_key(priv, password: str) -> bytes:
    salt = os.urandom(16)
    return salt + aes_encrypt(_kek(password, salt), priv_to_der(priv), b"sdms-privkey")


def unlock_private_key(blob: bytes, password: str):
    return load_priv(aes_decrypt(_kek(password, blob[:16]), blob[16:], b"sdms-privkey"))


def wrap_dek(pub, dek: bytes) -> bytes:
    return pub.encrypt(dek, _OAEP)


def unwrap_dek(priv, wrapped: bytes) -> bytes:
    return priv.decrypt(wrapped, _OAEP)


def sign(priv, data: bytes) -> bytes:
    return priv.sign(data, _PSS, hashes.SHA256())


def verify(pub, sig: bytes, data: bytes) -> None:
    pub.verify(sig, data, _PSS, hashes.SHA256())            # raises InvalidSignature

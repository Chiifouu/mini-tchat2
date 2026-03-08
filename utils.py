import os
import json
import base64
import hashlib
import hmac
import re
from enum import IntEnum
from typing import Dict, Tuple, Optional

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Signature import pss
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes


class RequestType(IntEnum):
    REGISTER = 0
    LOGIN = 1
    MESSAGE = 2
    GET_MESSAGES = 3
    GROUP_CREATE = 4
    GROUP_ADD_USER = 5
    GROUP_REMOVE_USER = 6
    GROUP_DELETE = 7
    GROUP_LEAVE = 8


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


def validate_username(username: str) -> None:
    # Autorise lettres/chiffres/_/-
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", username):
        raise ValueError("Username invalide (autorisé: a-z A-Z 0-9 _ - ; max 32).")


def pbkdf2_hash(password: str, salt: Optional[bytes] = None, iters: int = 200_000) -> Tuple[str, str, int]:
    if salt is None:
        salt = get_random_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=32)
    return b64e(salt), b64e(dk), iters


def pbkdf2_verify(password: str, salt_b64: str, hash_b64: str, iters: int) -> bool:
    salt = b64d(salt_b64)
    expected = b64d(hash_b64)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=32)
    return hmac.compare_digest(dk, expected)


def generate_rsa_keypair(bits: int = 2048) -> RSA.RsaKey:
    return RSA.generate(bits)


def export_public_pem(key: RSA.RsaKey) -> str:
    return key.publickey().export_key().decode("utf-8")


def export_private_pem_encrypted(key: RSA.RsaKey, password: str) -> bytes:
    return key.export_key(
        format="PEM",
        pkcs=8,
        protection="scryptAndAES128-CBC",
        passphrase=password.encode("utf-8"),
    )


def import_private_pem_encrypted(pem_bytes: bytes, password: str) -> RSA.RsaKey:
    return RSA.import_key(pem_bytes, passphrase=password.encode("utf-8"))


def import_public_pem(pem_str: str) -> RSA.RsaKey:
    return RSA.import_key(pem_str.encode("utf-8"))


def ensure_keys_on_disk(username: str, password: str, folder: str = "keys") -> Tuple[RSA.RsaKey, str]:
    validate_username(username)

    os.makedirs(folder, exist_ok=True)
    priv_path = os.path.join(folder, f"{username}_private.pem")
    pub_path = os.path.join(folder, f"{username}_public.pem")

    if os.path.exists(priv_path) and os.path.exists(pub_path):
        with open(priv_path, "rb") as f:
            priv = import_private_pem_encrypted(f.read(), password)
        with open(pub_path, "r", encoding="utf-8") as f:
            pub_pem = f.read()
        return priv, pub_pem

    key = generate_rsa_keypair()
    pub_pem = export_public_pem(key)
    priv_pem_enc = export_private_pem_encrypted(key, password)

    with open(priv_path, "wb") as f:
        f.write(priv_pem_enc)
    with open(pub_path, "w", encoding="utf-8") as f:
        f.write(pub_pem)

    return key, pub_pem


def aes_gcm_encrypt(plaintext: bytes) -> Tuple[bytes, bytes, bytes, bytes]:
    aes_key = get_random_bytes(32)
    nonce = get_random_bytes(12)
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return aes_key, nonce, ct, tag


def aes_gcm_decrypt(aes_key: bytes, nonce: bytes, ct: bytes, tag: bytes) -> bytes:
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)


def rsa_encrypt_key(aes_key: bytes, recipient_public_pem: str) -> str:
    pub = import_public_pem(recipient_public_pem)
    rsa = PKCS1_OAEP.new(pub, hashAlgo=SHA256)
    return b64e(rsa.encrypt(aes_key))


def rsa_decrypt_key(enc_key_b64: str, my_private: RSA.RsaKey) -> bytes:
    rsa = PKCS1_OAEP.new(my_private, hashAlgo=SHA256)
    return rsa.decrypt(b64d(enc_key_b64))


def sign_bytes(data: bytes, my_private: RSA.RsaKey) -> str:
    h = SHA256.new(data)
    sig = pss.new(my_private).sign(h)
    return b64e(sig)


def verify_signature(data: bytes, sig_b64: str, sender_public_pem: str) -> bool:
    try:
        pub = import_public_pem(sender_public_pem)
        h = SHA256.new(data)
        pss.new(pub).verify(h, b64d(sig_b64))
        return True
    except Exception:
        return False


def make_signed_payload(
    from_user: str,
    meta: Dict,
    plaintext: str,
    recipients_pubkeys: Dict[str, str],
    my_private: RSA.RsaKey
) -> Dict:
    ts = meta.get("time", "")
    full_plain = f"{from_user}|{ts}|{plaintext}".encode("utf-8")

    aes_key, nonce, ct, tag = aes_gcm_encrypt(full_plain)

    keys = {}
    for u, pub in recipients_pubkeys.items():
        keys[u] = rsa_encrypt_key(aes_key, pub)

    packet_core = {
        "ciphertext": b64e(ct),
        "nonce": b64e(nonce),
        "tag": b64e(tag),
        "keys": keys,
        "meta": meta,
    }

    to_sign = json.dumps(packet_core, sort_keys=True).encode("utf-8")
    packet_core["sig"] = sign_bytes(to_sign, my_private)
    return packet_core


def open_signed_payload(
    packet_core: Dict,
    my_username: str,
    my_private: RSA.RsaKey,
    sender_public_pem: str
) -> str:
    sig = packet_core.get("sig", "")
    core = dict(packet_core)
    core.pop("sig", None)

    to_verify = json.dumps(core, sort_keys=True).encode("utf-8")
    if not verify_signature(to_verify, sig, sender_public_pem):
        raise ValueError("Signature invalide")

    keys = core.get("keys", {})
    if my_username not in keys:
        raise ValueError("Clé AES manquante pour cet utilisateur")

    aes_key = rsa_decrypt_key(keys[my_username], my_private)
    pt = aes_gcm_decrypt(aes_key, b64d(core["nonce"]), b64d(core["ciphertext"]), b64d(core["tag"]))
    return pt.decode("utf-8")

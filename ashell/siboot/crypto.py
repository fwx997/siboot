"""The cryptography siboot uses, on the `cryptography` package a-Shell's
Python ships (3.4.8, built without Rust: only what that version has is
used, and `backend` is always given, as versions before 3.1 need)."""

import hashlib
import hmac

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

BACKEND = default_backend()


def hkdf(hash_name, ikm, salt, info, length=32):
    prk = hmac.new(salt, ikm, hash_name).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hash_name).digest()
        out += block
        counter += 1
    return out[:length]


def hkdf_sha512(ikm, salt, info, length=32):
    return hkdf("sha512", ikm, salt, info, length)


def aes_cbc(key, iv, data, encrypt):
    """AES-CBC without padding (`data` a whole number of blocks)."""
    c = Cipher(algorithms.AES(key), modes.CBC(iv), backend=BACKEND)
    op = c.encryptor() if encrypt else c.decryptor()
    return op.update(data) + op.finalize()


def des3_cbc_decrypt(key, iv, data):
    """Triple-DES-CBC without padding (a 24- or 16-byte key), for the
    PKCS#12 archives OpenSSL 1.x and LibreSSL write."""
    c = Cipher(algorithms.TripleDES(key), modes.CBC(iv), backend=BACKEND).decryptor()
    return c.update(data) + c.finalize()


# RFC 2268's PITABLE.
_RC2_PI = bytes.fromhex(
    "d978f9c419ddb5ed28e9fd794aa0d89dc67e37832b76538e624c6488448bfba2"
    "179a59f587b34f1361456d8d09817d32bd8f40eb86b77b0bf09521225c6b4e82"
    "54d66593ce60b21c7356c014a78cf1dc1275ca1f3bbee4d1423dd430a33cb626"
    "6fbf0eda4669075727f21d9bbc944303f811c7f690ef3ee706c3d52fc8661ed7"
    "08e8eade8052eef784aa72ac354d6a2a961ad2715a1549744b9fd05e0418a4ec"
    "c2e0416e0f51cbcc2491af50a1f47039997c3a8523b8b47afc02365b25559731"
    "2d5dfa98e38a92ae05df2910676cbac9d300e6cfe19ea82c6316013f58e289a9"
    "0d38341bab33ffb0bb480c5fb9b1cd2ec5f3db47e5a59c770aa62068fe7fc1ad")


def rc2_cbc_decrypt(key, effective_bits, iv, data):
    """RC2-CBC (RFC 2268) without padding: the certificate bags of the
    PKCS#12 archives OpenSSL 1.x and LibreSSL write use RC2 with 40
    effective bits, which `cryptography` doesn't offer."""
    pi = _RC2_PI
    t = len(key)
    l = bytearray(128)
    l[:t] = key
    for i in range(t, 128):
        l[i] = pi[(l[i - 1] + l[i - t]) & 0xFF]
    t8 = (effective_bits + 7) // 8
    tm = 0xFF % (1 << (8 + effective_bits - 8 * t8))
    l[128 - t8] = pi[l[128 - t8] & tm]
    for i in range(127 - t8, -1, -1):
        l[i] = pi[l[i + 1] ^ l[i + t8]]
    k = [l[2 * i] | (l[2 * i + 1] << 8) for i in range(64)]
    mask, out, prev = 0xFFFF, bytearray(), bytes(iv)
    for at in range(0, len(data), 8):
        block = data[at:at + 8]
        r = [block[0] | block[1] << 8, block[2] | block[3] << 8, block[4] | block[5] << 8, block[6] | block[7] << 8]
        j = 63
        for rounds, mash in ((5, True), (6, True), (5, False)):
            for _ in range(rounds):
                for i, s in ((3, 5), (2, 3), (1, 2), (0, 1)):
                    r[i] = ((r[i] >> s) | (r[i] << (16 - s))) & mask
                    r[i] = (r[i] - k[j] - (r[i - 1] & r[i - 2]) - ((~r[i - 1]) & r[i - 3])) & mask
                    j -= 1
            if mash:
                for i in (3, 2, 1, 0):
                    r[i] = (r[i] - k[r[i - 1] & 63]) & mask
        plain = bytes(b for w in r for b in (w & 0xFF, w >> 8))
        out += bytes(a ^ b for a, b in zip(plain, prev))
        prev = block
    return bytes(out)


def pkcs7_pad(data, block=16):
    n = block - len(data) % block
    return data + bytes((n,)) * n


def pkcs7_unpad(data, block=16):
    n = data[-1] if data else 0
    if not 1 <= n <= block or data[-n:] != bytes((n,)) * n:
        raise ValueError("bad padding")
    return data[:-n]


def aes_gcm_open(key, nonce, sealed, aad=b""):
    """`sealed` is ciphertext + 16-byte tag. Raises ValueError."""
    try:
        return AESGCM(key).decrypt(nonce, sealed, aad)
    except Exception as e:
        raise ValueError("authentication failed") from e


def chacha_seal(key, nonce, plain, aad=b""):
    return ChaCha20Poly1305(key).encrypt(nonce, plain, aad)


def chacha_open(key, nonce, sealed, aad=b""):
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, sealed, aad)
    except Exception as e:
        raise ValueError("authentication failed") from e


def ed25519_public(seed):
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def ed25519_sign(seed, message):
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def x25519_pair():
    """(private key object, its 32-byte public key)."""
    k = x25519.X25519PrivateKey.generate()
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_private(raw):
    """(private key object, its 32-byte public key) for a 32-byte private key."""
    k = x25519.X25519PrivateKey.from_private_bytes(raw)
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_shared(private, peer_public):
    return private.exchange(x25519.X25519PublicKey.from_public_bytes(peer_public))


def chacha(key):
    """A ChaCha20-Poly1305 key kept for many packets: `.encrypt(nonce, data,
    aad)` and `.decrypt(nonce, sealed, aad)` (raises on a bad tag)."""
    return ChaCha20Poly1305(key)


def rsa_generate(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits, backend=BACKEND)


def rsa_from_der(der):
    """A PKCS#8 or PKCS#1 DER private key."""
    return serialization.load_der_private_key(der, password=None, backend=BACKEND)


def rsa_to_der(key):
    """PKCS#8 DER (how siboot keeps signing-key.der)."""
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def rsa_public_pkcs1(key):
    """RSAPublicKey DER (what a certificate's SubjectPublicKeyInfo wraps)."""
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)


def rsa_sign_sha256(key, data):
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def sha256(data):
    return hashlib.sha256(data).digest()

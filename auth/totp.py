"""HOTP (RFC 4226) et TOTP (RFC 6238)."""
import hashlib
import hmac
import struct
import time


def hotp(secret, compteur, chiffres=6):
    h = hmac.new(secret, struct.pack(">Q", compteur), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** chiffres
    return str(code).zfill(chiffres)


def totp(secret, t=None, pas=30, chiffres=6):
    t = time.time() if t is None else t
    return hotp(secret, int(t // pas), chiffres)


def verifier_totp(secret, code, t=None, pas=30, fenetre=1):
    t = time.time() if t is None else t
    return any(hmac.compare_digest(totp(secret, t + d * pas, pas), code)
               for d in range(-fenetre, fenetre + 1))


def secondes_restantes(pas=30, t=None):
    t = time.time() if t is None else t
    return pas - int(t % pas)

"""ElGamal : chiffrement et signature (sur un premier sûr)."""
import hashlib
import secrets
from .maths import (generer_premier_sur, pgcd, inverse_mod, puissance_mod,
                    octets_vers_int, int_vers_octets)


def generer_cles(taille=256):
    p, _ = generer_premier_sur(taille)
    g = 2
    x = secrets.randbelow(p - 3) + 2
    y = puissance_mod(g, x, p)
    return (p, g, y), (p, x)


def chiffrer(data, pub):
    p, g, y = pub
    m = octets_vers_int(data)
    if m >= p:
        raise ValueError("Message trop long pour ce module")
    k = secrets.randbelow(p - 3) + 2
    return (puissance_mod(g, k, p), m * puissance_mod(y, k, p) % p)


def dechiffrer(c, priv):
    p, x = priv
    c1, c2 = c
    s = puissance_mod(c1, x, p)
    return int_vers_octets(c2 * inverse_mod(s, p) % p)


def _hash(data, p):
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % (p - 1)


def signer(data, priv, g=2):
    p, x = priv
    h = _hash(data, p)
    while True:
        k = secrets.randbelow(p - 3) + 2
        if pgcd(k, p - 1) == 1:
            break
    r = puissance_mod(g, k, p)
    s = (h - x * r) * inverse_mod(k, p - 1) % (p - 1)
    return (r, s)


def verifier(data, signature, pub):
    p, g, y = pub
    r, s = signature
    if not 0 < r < p:
        return False
    h = _hash(data, p)
    return puissance_mod(g, h, p) == puissance_mod(y, r, p) * puissance_mod(r, s, p) % p

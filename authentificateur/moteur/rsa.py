"""RSA 'manuel' (pédagogique, sans padding OAEP)."""
import hashlib
from .maths import (generer_premier, pgcd, inverse_mod, puissance_mod,
                    octets_vers_int, int_vers_octets)


def generer_cles(taille=512):
    e = 65537
    while True:
        p = generer_premier(taille // 2)
        q = generer_premier(taille // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if pgcd(e, phi) == 1:
            break
    n = p * q
    d = inverse_mod(e, phi)
    return (n, e), (n, d)


def chiffrer(data, pub):
    n, e = pub
    m = octets_vers_int(data)
    if m >= n:
        raise ValueError("Message trop long pour cette clé")
    return puissance_mod(m, e, n)


def dechiffrer(c, priv):
    n, d = priv
    return int_vers_octets(puissance_mod(c, d, n))


def _hash(data, n):
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % n


def signer(data, priv):
    n, d = priv
    return puissance_mod(_hash(data, n), d, n)


def verifier(data, signature, pub):
    n, e = pub
    return puissance_mod(signature, e, n) == _hash(data, n)

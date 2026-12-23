"""Sac à dos de Merkle-Hellman (pédagogique, cassable par LLL / Shamir)."""
import secrets
from .maths import pgcd, inverse_mod

N = 8  # un bloc = un octet


def generer_cles(taille=32):
    """taille = nombre de bits de chaque incrément de la suite super-croissante."""
    w, total = [], 0
    for _ in range(N):
        wi = total + secrets.randbits(taille) + 1
        w.append(wi)
        total += wi
    q = total + secrets.randbits(taille) + 1
    while True:
        r = secrets.randbelow(q - 2) + 2
        if pgcd(r, q) == 1:
            break
    b = [r * wi % q for wi in w]
    return b, (w, q, r)


def chiffrer(data, pub):
    return [sum(pub[i] for i in range(N) if (octet >> (N - 1 - i)) & 1)
            for octet in data]


def dechiffrer(c, priv):
    w, q, r = priv
    r_inv = inverse_mod(r, q)
    out = bytearray()
    for bloc in c:
        s = bloc * r_inv % q
        octet = 0
        for i in range(N - 1, -1, -1):
            if w[i] <= s:
                s -= w[i]
                octet |= 1 << (N - 1 - i)
        out.append(octet)
    return bytes(out)

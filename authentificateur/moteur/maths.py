"""Briques arithmétiques de base (cours de Math pour la Crypto)."""
import secrets

PETITS_PREMIERS = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
                   53, 59, 61, 67, 71, 73, 79, 83, 89, 97]


def pgcd(a, b):
    while b:
        a, b = b, a % b
    return abs(a)


def euclide_etendu(a, b):
    """Retourne (g, x, y) avec a*x + b*y = g = pgcd(a, b)."""
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q = a // b
        a, b = b, a - q * b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def inverse_mod(a, n):
    g, x, _ = euclide_etendu(a % n, n)
    if g != 1:
        raise ValueError("Pas d'inverse modulaire (pgcd != 1)")
    return x % n


def puissance_mod(a, e, n):
    """Exponentiation rapide (square and multiply) : a^e mod n."""
    r, a = 1, a % n
    while e > 0:
        if e & 1:
            r = r * a % n
        a = a * a % n
        e >>= 1
    return r


def miller_rabin(n, k=20):
    if n < 2:
        return False
    for p in PETITS_PREMIERS:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)  # pow natif : plus rapide, même résultat que puissance_mod
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _candidat(bits):
    return secrets.randbits(bits) | (1 << (bits - 1)) | 1


def generer_premier(bits):
    while True:
        n = _candidat(bits)
        if miller_rabin(n):
            return n


def generer_premier_sur(bits):
    """Premier sûr p = 2q + 1 (q premier). Retourne (p, q)."""
    while True:
        q = _candidat(bits - 1)
        p = 2 * q + 1
        if any(q % s == 0 or p % s == 0 for s in PETITS_PREMIERS):
            continue
        if miller_rabin(q) and miller_rabin(p):
            return p, q


def octets_vers_int(data):
    """Préfixe 0x01 pour ne pas perdre les octets nuls de tête."""
    return int.from_bytes(b"\x01" + data, "big")


def int_vers_octets(n):
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[:1] != b"\x01":
        raise ValueError("Déchiffrement invalide")
    return b[1:]

"""Protocole d'authentification : enrôlement + défi-réponse + code TOTP.

1. L'appareil génère sa paire de clés et envoie la clé publique au serveur.
2. Le serveur crée un secret TOTP et le renvoie CHIFFRÉ avec la clé publique
   (remplace le QR code de Google Authenticator).
3. Connexion : le serveur envoie un défi chiffré ; l'appareil le déchiffre
   (preuve de possession de la clé privée) et fournit le code TOTP courant.
"""
import hmac
import secrets
from moteur import rsa, elgamal, knapsack
from . import totp

ALGOS = {"RSA": rsa, "ElGamal": elgamal, "Sac à dos": knapsack}
TAILLES = {"RSA": 512, "ElGamal": 256, "Sac à dos": 32}


class Serveur:
    def __init__(self):
        self.comptes, self.defis = {}, {}

    def enroler(self, user, algo, pub):
        secret = secrets.token_bytes(20)
        self.comptes[user] = {"algo": algo, "pub": pub, "secret": secret}
        return ALGOS[algo].chiffrer(secret, pub)

    def lancer_defi(self, user):
        compte = self.comptes[user]
        nonce = secrets.token_bytes(16)
        self.defis[user] = nonce
        return ALGOS[compte["algo"]].chiffrer(nonce, compte["pub"])

    def verifier(self, user, nonce_rep, code):
        nonce = self.defis.pop(user, None)
        if nonce is None:
            return False, "Aucun défi en cours"
        if not hmac.compare_digest(nonce, nonce_rep):
            return False, "Défi incorrect (mauvaise clé privée)"
        if not totp.verifier_totp(self.comptes[user]["secret"], code):
            return False, "Code TOTP invalide"
        return True, "Authentification réussie"


class Appareil:
    def __init__(self, algo, taille=None):
        self.algo = algo
        self.pub, self.priv = ALGOS[algo].generer_cles(taille or TAILLES[algo])
        self.secret = None

    def finaliser_enrolement(self, chiffre):
        self.secret = ALGOS[self.algo].dechiffrer(chiffre, self.priv)

    def code(self):
        return totp.totp(self.secret)

    def repondre(self, defi):
        return ALGOS[self.algo].dechiffrer(defi, self.priv)

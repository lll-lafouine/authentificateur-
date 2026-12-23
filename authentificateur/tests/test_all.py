import sys, os, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from moteur import maths, rsa, elgamal, knapsack
from auth import totp
from auth.protocole import Serveur, Appareil, ALGOS


class TestMaths(unittest.TestCase):
    def test_inverse(self):
        self.assertEqual(maths.inverse_mod(3, 11), 4)

    def test_puissance(self):
        self.assertEqual(maths.puissance_mod(7, 560, 561), pow(7, 560, 561))

    def test_miller_rabin(self):
        self.assertTrue(maths.miller_rabin(2**127 - 1))
        self.assertFalse(maths.miller_rabin(561))  # nombre de Carmichael


class TestAlgos(unittest.TestCase):
    def test_rsa(self):
        pub, priv = rsa.generer_cles(512)
        msg = b"bonjour\x00\x00"
        self.assertEqual(rsa.dechiffrer(rsa.chiffrer(msg, pub), priv), msg)
        s = rsa.signer(b"defi", priv)
        self.assertTrue(rsa.verifier(b"defi", s, pub))
        self.assertFalse(rsa.verifier(b"autre", s, pub))

    def test_elgamal(self):
        pub, priv = elgamal.generer_cles(256)
        msg = b"secret-de-20-octets!"
        self.assertEqual(elgamal.dechiffrer(elgamal.chiffrer(msg, pub), priv), msg)
        s = elgamal.signer(b"defi", priv)
        self.assertTrue(elgamal.verifier(b"defi", s, pub))
        self.assertFalse(elgamal.verifier(b"autre", s, pub))

    def test_knapsack(self):
        pub, priv = knapsack.generer_cles()
        msg = bytes(range(256))
        self.assertEqual(knapsack.dechiffrer(knapsack.chiffrer(msg, pub), priv), msg)


class TestTOTP(unittest.TestCase):
    def test_vecteurs_rfc4226(self):
        s = b"12345678901234567890"
        self.assertEqual([totp.hotp(s, i) for i in (0, 1, 9)],
                         ["755224", "287082", "520489"])

    def test_vecteur_rfc6238(self):
        self.assertEqual(totp.totp(b"12345678901234567890", t=59, chiffres=8), "94287082")


class TestProtocole(unittest.TestCase):
    def test_flux_complet(self):
        for algo in ALGOS:
            with self.subTest(algo=algo):
                srv, app = Serveur(), Appareil(algo)
                app.finaliser_enrolement(srv.enroler("alice", algo, app.pub))
                defi = srv.lancer_defi("alice")
                ok, _ = srv.verifier("alice", app.repondre(defi), app.code())
                self.assertTrue(ok)

    def test_mauvais_appareil(self):
        srv, app, intrus = Serveur(), Appareil("RSA"), Appareil("RSA")
        app.finaliser_enrolement(srv.enroler("alice", "RSA", app.pub))
        defi = srv.lancer_defi("alice")
        with self.assertRaises(Exception):
            ok, _ = srv.verifier("alice", intrus.repondre(defi), "000000")
            self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)

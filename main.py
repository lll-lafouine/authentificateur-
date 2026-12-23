"""Interface Kivy : simulateur d'authentificateur (RSA / ElGamal / Sac à dos)."""
import threading
import time

from kivy.app import App
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.scrollview import ScrollView
from kivy.uix.spinner import Spinner

from auth import totp
from auth.protocole import ALGOS, TAILLES, Appareil, Serveur

USER = "etudiant"


class Racine(BoxLayout):
    def __init__(self, **kw):
        super().__init__(orientation="vertical", padding=16, spacing=10, **kw)
        self.serveur, self.appareil = Serveur(), None

        self.add_widget(Label(text="Authentificateur\nRSA • ElGamal • Sac à dos",
                              font_size="20sp", size_hint_y=None, height=80))
        self.choix = Spinner(text="RSA", values=list(ALGOS),
                             size_hint_y=None, height=56)
        self.add_widget(self.choix)

        self.btn_enrol = Button(text="1. Enrôler l'appareil",
                                size_hint_y=None, height=56)
        self.btn_enrol.bind(on_release=self.enroler)
        self.add_widget(self.btn_enrol)

        self.code = Label(text="------", font_size="48sp",
                          size_hint_y=None, height=90)
        self.add_widget(self.code)
        self.reste = Label(text="", size_hint_y=None, height=30)
        self.add_widget(self.reste)

        self.btn_auth = Button(text="2. Se connecter (défi + code)",
                               size_hint_y=None, height=56, disabled=True)
        self.btn_auth.bind(on_release=self.authentifier)
        self.add_widget(self.btn_auth)

        self.btn_test = Button(text="3. Auto-test des 3 algorithmes",
                               size_hint_y=None, height=56)
        self.btn_test.bind(on_release=self.autotest)
        self.add_widget(self.btn_test)

        self.journal = Label(text="Prêt.", size_hint_y=None, halign="left",
                             valign="top", markup=False)
        self.journal.bind(width=lambda w, v: setattr(w, "text_size", (v, None)),
                          texture_size=lambda w, v: setattr(w, "height", v[1]))
        scroll = ScrollView()
        scroll.add_widget(self.journal)
        self.add_widget(scroll)

        Clock.schedule_interval(self.maj_code, 1)

    # -- utilitaires -------------------------------------------------------
    def log(self, msg):
        Clock.schedule_once(lambda dt: setattr(
            self.journal, "text", self.journal.text + "\n" + msg))

    def maj_code(self, dt):
        if self.appareil and self.appareil.secret:
            self.code.text = self.appareil.code()
            self.reste.text = "Expire dans %d s" % totp.secondes_restantes()

    # -- actions -----------------------------------------------------------
    def enroler(self, *_):
        algo = self.choix.text
        self.btn_enrol.disabled = True
        self.log("Génération des clés %s..." % algo)
        threading.Thread(target=self._enroler, args=(algo,), daemon=True).start()

    def _enroler(self, algo):
        try:
            t0 = time.time()
            app = Appareil(algo)
            t1 = time.time()
            chiffre = self.serveur.enroler(USER, algo, app.pub)
            app.finaliser_enrolement(chiffre)
            t2 = time.time()
            self.appareil = app
            self.log("Clés générées en %.2f s" % (t1 - t0))
            self.log("Secret TOTP transmis chiffré, déchiffré en %.3f s" % (t2 - t1))
            Clock.schedule_once(lambda dt: setattr(self.btn_auth, "disabled", False))
        except Exception as e:  # affichage de l'erreur à l'écran
            self.log("Erreur : %s" % e)
        finally:
            Clock.schedule_once(lambda dt: setattr(self.btn_enrol, "disabled", False))

    def authentifier(self, *_):
        try:
            defi = self.serveur.lancer_defi(USER)
            reponse = self.appareil.repondre(defi)
            ok, msg = self.serveur.verifier(USER, reponse, self.appareil.code())
            self.log(("✔ " if ok else "✘ ") + msg)
        except Exception as e:
            self.log("Erreur : %s" % e)


    def autotest(self, *_):
        self.btn_test.disabled = True
        self.log("--- Auto-test des 3 algorithmes ---")
        threading.Thread(target=self._autotest, daemon=True).start()

    def _autotest(self):
        msg = b"Bonjour ENSP"
        try:
            for nom, mod in ALGOS.items():
                t0 = time.time()
                pub, priv = mod.generer_cles(TAILLES[nom])
                t1 = time.time()
                ok = mod.dechiffrer(mod.chiffrer(msg, pub), priv) == msg
                t2 = time.time()
                ligne = "%s : cles %.2f s, chiffrement/dechiffrement %s (%.3f s)" % (
                    nom, t1 - t0, "OK" if ok else "ECHEC", t2 - t1)
                if hasattr(mod, "signer"):
                    sig = mod.signer(b"defi", priv)
                    bon = mod.verifier(b"defi", sig, pub) and not mod.verifier(b"autre", sig, pub)
                    ligne += ", signature " + ("OK" if bon else "ECHEC")
                self.log(ligne)
            for nom in ALGOS:
                srv, app = Serveur(), Appareil(nom)
                app.finaliser_enrolement(srv.enroler(USER, nom, app.pub))
                _, m = srv.verifier(USER, app.repondre(srv.lancer_defi(USER)), app.code())
                self.log("Authentification %s : %s (code TOTP %s)" % (nom, m, app.code()))
            self.log("--- Fin de l'auto-test ---")
        except Exception as e:
            self.log("Erreur : %s" % e)
        finally:
            Clock.schedule_once(lambda dt: setattr(self.btn_test, "disabled", False))


class AuthApp(App):
    title = "Authentificateur"

    def build(self):
        Window.clearcolor = (0.08, 0.09, 0.12, 1)
        return Racine()


if __name__ == "__main__":
    AuthApp().run()

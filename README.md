# Authentificateur (TPE Math pour la Crypto, SEC 417)

Simulateur d'authentificateur type Google/Microsoft Authenticator avec RSA,
ElGamal et sac à dos (Merkle-Hellman). Python + Kivy.

## Structure
- `moteur/` : maths.py, rsa.py, elgamal.py, knapsack.py (écrits à la main)
- `auth/` : totp.py (RFC 4226/6238), protocole.py (serveur simulé + appareil)
- `main.py` : interface Kivy
- `tests/test_all.py` : tests (`python -m unittest discover -s tests -v`)

## Essai sur PC
    pip install kivy
    python main.py

## Construire l'APK (WSL2 Ubuntu sous Windows, ou Linux)
    sudo apt update
    sudo apt install -y git zip unzip openjdk-17-jdk python3-pip autoconf \
      libtool pkg-config zlib1g-dev libncurses-dev cmake libffi-dev libssl-dev
    pip3 install --user --upgrade buildozer cython virtualenv
    cd authentificateur
    buildozer android debug
L'APK est produit dans `bin/`. Le premier build dure 20 à 40 min (téléchargement SDK/NDK).
Installer sur le téléphone : `adb install bin/*.apk` ou copier le fichier puis l'ouvrir.

## Build automatique sans WSL (GitHub Actions)
1. Créer un dépôt GitHub et y pousser tout le dossier (dossier caché `.github` inclus).
2. Onglet Actions > "Build APK" > Run workflow (ou simple push sur main).
3. À la fin (20-40 min), télécharger l'artefact `authentificateur-apk` (zip contenant l'APK).

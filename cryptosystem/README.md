# CryptoLab Pro v4.0

> **Laboratoire de Cryptographie Appliquée** — Application desktop Python (Tkinter)  
> Interface premium sombre avec 6 modules de TP couvrant toute la cryptographie moderne.

---

## 🚀 Lancement rapide

### Prérequis

- Python **3.10+** installé
- pip disponible

### 1. Installer les dépendances

Ouvre un terminal dans le dossier du projet :

```bash
cd c:\Users\dell\Downloads\cryptosystem\cryptosystem
pip install pycryptodome cryptography sympy
```

> ⚠️ Si tu as à la fois `pycrypto` et `pycryptodome`, désinstalle `pycrypto` d'abord :
> ```bash
> pip uninstall pycrypto
> pip install pycryptodome
> ```

### 2. Lancer l'application

```bash
python main.py
```

Ou en double-cliquant sur `main.py` si Python est associé aux fichiers `.py`.

---

## 📁 Structure du projet

```
cryptosystem/
│
├── main.py                      ← Point d'entrée (lance l'interface)
│
├── gui/
│   └── interface.py             ← Interface graphique complète (7 pages)
│
├── classique/
│   └── logic.py                 ← TP1 : Chiffrement classique
│
├── symetrique/
│   ├── logic.py                 ← TP2 : Chiffrement symétrique
│   ├── twofish.py               ← Implémentation Twofish (pure Python)
│   └── serpent.py               ← Implémentation Serpent (pure Python)
│
├── asymetrique/
│   └── logic.py                 ← TP3 : Chiffrement asymétrique
│
├── hachage/
│   └── logic.py                 ← TP4 : Fonctions de hachage & HMAC
│
├── signatures/
│   └── logic.py                 ← TP5 : Signatures numériques
│
├── application/
│   └── logic.py                 ← TP6 : Application sécurisée
│
└── requirement.txt              ← Dépendances pip
```

---

## 📚 Modules & Algorithmes

### TP 1 — Chiffrement Classique
| Algorithme | Chiffrer | Déchiffrer |
|---|---|---|
| César | ✅ | ✅ |
| Vigenère | ✅ | ✅ |
| Affine | ✅ | ✅ |
| Hill 2×2 | ✅ | ✅ |
| Hill 3×3 | ✅ | ✅ |
| OTP / Vernam | ✅ | ✅ |

> Hill 3×3 vérifie automatiquement `gcd(det(M), 26) = 1` avant de chiffrer.  
> OTP génère automatiquement une clé aléatoire si aucune n'est fournie.

---

### TP 2 — Cryptographie Symétrique
| Algorithme | Modes |
|---|---|
| AES | CBC / ECB / CTR (128, 192, 256 bits) |
| Triple-DES (3DES) | CBC / ECB |
| DES | CBC / ECB |
| RC4 | Flux |
| **Benchmark finalistes AES** | Rijndael · Twofish · Serpent · RC6 · MARS |

> Le benchmark mesure le temps d'exécution sur 100 itérations.  
> Twofish et Serpent sont inclus en **pure Python** (aucune dépendance externe).

---

### TP 3 — Cryptographie Asymétrique
| Algorithme | Fonctions |
|---|---|
| RSA-OAEP | Génération 2048 bits · Chiffrement · Déchiffrement |
| Diffie-Hellman | Échange de clés · Paramètres auto-générés |
| ElGamal | Génération · Chiffrement · Déchiffrement complet |
| ECDH | Échange sur SECP256R1 · Dérivation HKDF-SHA256 |

---

### TP 4 — Hachage & HMAC
| Fonction | Type |
|---|---|
| MD5 | Hash |
| SHA-1 | Hash |
| SHA-256 | Hash |
| SHA-512 | Hash |
| SHA3-256 | Hash |
| BLAKE2b | Hash |
| HMAC | MD5 / SHA-256 / SHA-512 |

---

### TP 5 — Signatures Numériques
| Algorithme | Signer | Vérifier |
|---|---|---|
| RSA-PSS | ✅ | ✅ |
| RSA PKCS#1 v1.5 | ✅ | ✅ |
| DSA | ✅ | ✅ |
| ECDSA (SECP256R1) | ✅ | ✅ |
| ElGamal Signature | ✅ | ✅ |

> Toutes les vérifications retournent `✅ VALIDE` ou `❌ INVALIDE` clairement.

---

### TP 6 — Application Sécurisée
| Fonctionnalité | Description |
|---|---|
| **Chat TCP Sécurisé** | Serveur + Client en threads. Handshake RSA → Canal AES-CBC |
| **Vote Homomorphe Paillier** | Addition de votes chiffrés sans déchiffrement individuel |
| **UDP Chiffré** | Envoi de paquets UDP chiffrés AES-CBC en local |

---

## 🏗️ Architecture MVC

```
Vue (gui/interface.py)
    ↓ appelle
Contrôleur implicite (callbacks dans les pages)
    ↓ appelle
Modèle (*/logic.py — algorithmes purs, sans tkinter)
```

- **Séparation stricte** : aucun code crypto dans `interface.py`
- **Threads** pour les opérations longues (RSA, benchmark, chat)
- **Queue** pour la communication thread → GUI (TP6 chat)

---

## 🔧 Dépendances

```
pycryptodome    # AES, DES, 3DES, RC4, RSA
cryptography    # ECDH, DSA, ECDSA, HKDF
sympy           # (disponible si besoin)
```

Twofish et Serpent sont **bundlés** dans `symetrique/twofish.py` et `symetrique/serpent.py` — aucune installation requise.

---

## 🖥️ Interface

- Design **dark premium** (fond `#0d0f14`, accents cyber `#00d4aa`)
- Sidebar avec **indicateur actif** et effet hover
- **Console de résultats** colorée par type (OK / WARN / ERREUR / INFO)
- Boutons **COPIER** et **EFFACER** sur chaque console
- Toutes les opérations longues s'exécutent dans des **threads** pour ne pas bloquer l'interface

---

## ⚡ Exemples d'utilisation rapide

### TP 1 — Hill 3×3
- Matrice par défaut : `[[6,24,1],[13,16,10],[20,17,15]]`
- Texte : `CRYPTOGRAPHIE` → chiffre en 15 lettres → redéchiffre correctement

### TP 2 — AES CBC 256 bits
- Entrez n'importe quel texte → cliquez **CHIFFRER** → observez le ciphertext hex
- Cliquez **DÉCHIFFRER** → récupère le texte original automatiquement

### TP 5 — RSA-PSS
- Texte par défaut → **SIGNER** (génère clés + signature) → **VÉRIFIER** → `✅ VALIDE`

### TP 6 — Vote Paillier
- Bulletins : `1 0 1 1 0 1 0 1` → **SIMULER** → affiche OUI/NON **sans déchiffrer individuellement**

### TP 6 — Chat TCP
1. Cliquer **▶ DÉMARRER SERVEUR**
2. Cliquer **▶ CONNECTER CLIENT**  
3. Taper un message côté client → **⇒ ENVOYER**
4. Observer le handshake RSA + les messages chiffrés AES-CBC dans la console

---

## 📋 Raccourcis clavier

| Action | Raccourci |
|---|---|
| Fermer l'application | `Alt+F4` |
| Scroll dans les pages | `Molette souris` |

---

*CryptoLab Pro v4.0 — Laboratoire de Cryptographie Appliquée*  
*Tous les algorithmes sont implémentés à des fins pédagogiques.*

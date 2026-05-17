# main.py
import sys
import os

# Ajoute le chemin racine pour éviter les erreurs d'importation
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from gui.interface import CryptoLabUI

if __name__ == "__main__":
    app = CryptoLabUI()
    app.mainloop()
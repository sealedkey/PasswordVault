@echo off
:: PasswordVault – Windows wrapper
:: %~dp0 = Verzeichnis dieser .bat-Datei (immer korrekt, egal von wo aufgerufen)
python "%~dp0cli\password.py" %*

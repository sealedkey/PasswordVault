# ============================================================
#  PasswordVault - Installer
#  Fuegt den Vault-Ordner zum User-PATH hinzu, sodass
#  "password" von ueberall in PowerShell funktioniert.
#  Kein Admin-Recht erforderlich.
# ============================================================

$ErrorActionPreference = "Stop"

function OK($msg)   { Write-Host "  [OK]  $msg" -ForegroundColor Green  }
function ERR($msg)  { Write-Host "  [!!]  $msg" -ForegroundColor Red    }
function INFO($msg) { Write-Host "  [i]   $msg" -ForegroundColor Cyan   }
function WARN($msg) { Write-Host "  [!]   $msg" -ForegroundColor Yellow }

Write-Host ""
Write-Host "  PasswordVault Installer" -ForegroundColor White
Write-Host "  ---------------------------------------" -ForegroundColor DarkGray
Write-Host ""

# -- 1. Python pruefen ----------------------------------------
INFO "Pruefe Python-Installation..."
try {
    $pyVersion = & python --version 2>&1
    OK "Python gefunden: $pyVersion"
} catch {
    ERR "Python nicht gefunden. Installiere Python 3.10+ von https://python.org"
    exit 1
}

# -- 2. Abhaengigkeiten installieren --------------------------
INFO "Installiere Python-Abhaengigkeiten..."
$reqFile = Join-Path $PSScriptRoot "requirements.txt"
& python -m pip install -r $reqFile --quiet
if ($LASTEXITCODE -ne 0) {
    ERR "pip install fehlgeschlagen. Pruefe deine Internetverbindung."
    exit 1
}
OK "Abhaengigkeiten installiert (cryptography, pyperclip)"

# -- 3. Vault-Ordner in User-PATH eintragen -------------------
INFO "Trage PasswordVault in den User-PATH ein..."

$vaultDir    = $PSScriptRoot
$currentPath = [Environment]::GetEnvironmentVariable("PATH", "User")

if ($currentPath -like "*$vaultDir*") {
    WARN "Ordner ist bereits im PATH - kein Eintrag noetig."
} else {
    $newPath = $currentPath + ";" + $vaultDir
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "User")
    OK "PATH aktualisiert: $vaultDir"
}

# -- 4. PowerShell-ExecutionPolicy pruefen --------------------
INFO "Pruefe PowerShell-ExecutionPolicy..."
$policy = Get-ExecutionPolicy -Scope CurrentUser
if ($policy -eq "Restricted") {
    WARN "ExecutionPolicy ist Restricted - setze auf RemoteSigned..."
    Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force
    OK "ExecutionPolicy gesetzt."
} else {
    OK "ExecutionPolicy OK ($policy)"
}

# -- 5. Vault initialisieren (falls noch nicht vorhanden) -----
$vaultFile = Join-Path $PSScriptRoot "vault.enc"
if (-not (Test-Path $vaultFile)) {
    Write-Host ""
    INFO "Kein Vault gefunden - starte Initialisierung..."
    Write-Host ""
    & python "$PSScriptRoot\cli\password.py" init
} else {
    OK "Vorhandener Vault erkannt - kein Init noetig."
}

# -- Fertig ---------------------------------------------------
Write-Host ""
Write-Host "  ---------------------------------------" -ForegroundColor DarkGray
OK "Installation abgeschlossen!"
Write-Host ""
INFO "WICHTIG: Starte PowerShell neu, damit PATH wirksam wird."
Write-Host ""
INFO "Danach einfach tippen:"
Write-Host "    password add github"          -ForegroundColor White
Write-Host "    password list"                -ForegroundColor White
Write-Host "    password get github --show"   -ForegroundColor White
Write-Host "    password generate --length 32" -ForegroundColor White
Write-Host ""

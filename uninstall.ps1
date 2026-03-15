# ============================================================
#  PasswordVault – Uninstaller
#  Entfernt den PATH-Eintrag sauber wieder.
#  Vault-Daten werden NICHT gelöscht.
# ============================================================

function OK($msg)   { Write-Host "  [OK]  $msg" -ForegroundColor Green }
function INFO($msg) { Write-Host "  [i]   $msg" -ForegroundColor Cyan  }
function WARN($msg) { Write-Host "  [!]   $msg" -ForegroundColor Yellow }

Write-Host ""
Write-Host "  PasswordVault Uninstaller" -ForegroundColor White
Write-Host "  ───────────────────────────────────────" -ForegroundColor DarkGray
Write-Host ""

$vaultDir    = $PSScriptRoot
$currentPath = [Environment]::GetEnvironmentVariable("PATH", "User")

if ($currentPath -like "*$vaultDir*") {
    $newPath = ($currentPath -split ";" | Where-Object { $_ -ne $vaultDir }) -join ";"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "User")
    OK "PATH-Eintrag entfernt."
} else {
    WARN "Kein PATH-Eintrag gefunden — nichts zu tun."
}

INFO "Vault-Daten (vault.enc, backups/) wurden NICHT gelöscht."
INFO "Starte PowerShell neu damit die Änderung wirksam wird."
Write-Host ""

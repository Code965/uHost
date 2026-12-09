# Guida all'installazione

## Prerequisiti

| Componente | Versione | Verifica |
|---|---|---|
| Windows | 10/11 x64, Windows Server 2019+ (sviluppo: Windows 11) | `winver` |
| .NET Desktop Runtime | 10.x x64 | `dotnet --list-runtimes` → `Microsoft.WindowsDesktop.App 10.*` |
| IIS Express | 10.x (x64; x86 opzionale) | `Test-Path "C:\Program Files\IIS Express\iisexpress.exe"` |
| .NET Framework | 4.8 (per le app Web Forms ospitate) | registro `NDP\v4\Full Release ≥ 528040` |

Verifica completa e in sola lettura: `powershell -ExecutionPolicy Bypass -File .\Test-uHostPrerequisites.ps1`.

L'MSI non installa questi prerequisiti (scelta: nessun componente non necessario); li distribuisce IT.

## Installazione (IT, privilegi amministrativi solo per l'installazione)

```powershell
# 1) verifica integrità
Get-FileHash .\uHost-1.0.0-x64.msi -Algorithm SHA256      # confronta con SHA256SUMS.txt
Get-AuthenticodeSignature .\uHost-1.0.0-x64.msi            # release firmate: Status = Valid, firmatario atteso
# 2) installazione silenziosa con log
msiexec /i uHost-1.0.0-x64.msi /qn /l*v "$env:TEMP\uhost-install.log"
```

### File e modifiche di sistema

| Elemento | Posizione |
|---|---|
| Applicazione | `C:\Program Files\uHost\` (`uHost.exe`, librerie, `CertificateInstaller.exe`, `JexusManager.AppCmd.exe`, `LICENSE.md`, `THIRD_PARTY_NOTICES.md`, `ThirdPartyNotices.txt`, `policy\policy.example.json`, `Test-uHostPrerequisites.ps1`) |
| Shortcut | Start → uHost → uHost (pubblicizzato MSI) |
| Registro | `HKLM\SOFTWARE\uHost` (nessun valore funzionale; voce di disinstallazione standard di Windows Installer) |
| Non installati | servizi, regole firewall, certificati, URL ACL, policy, variabili d'ambiente, componenti .NET/IIS Express |

### Policy aziendale (opzionale ma raccomandata)

Copiare `policy.json` in `%ProgramData%\UrbiStat\uHost\` con ACL admin-only in scrittura (vedi [SECURITY_GUIDE](../security/SECURITY_GUIDE.md#3-policy-aziendale)).

## Dati creati all'uso (per utente)

`%LOCALAPPDATA%\UrbiStat\uHost\` → `settings.json`, `lists\`, `logs\`, `backups\`, `crash\` (ACL owner-only). Il nome di cartella `UrbiStat` è mantenuto per compatibilità con policy e dati esistenti.

## Aggiornamento

Installare la nuova release MSI (MajorUpgrade): sostituisce i file, conserva dati utente e policy. Nessun aggiornamento automatico da Internet.

## Disinstallazione

```powershell
msiexec /x uHost-1.0.0-x64.msi /qn
```
Rimuove i file di programma e lo shortcut. **Non** rimuove `%LOCALAPPDATA%\UrbiStat\uHost` (backup e log) né `%ProgramData%\UrbiStat\uHost\policy.json`: eliminarli manualmente solo dopo verifica, secondo la policy di retention aziendale.

## Modalità portabile (solo test)

Lo ZIP `uHost-1.0.0-win-x64-unsigned.zip` può essere estratto in una cartella e avviato (`uHost.exe`). La policy aziendale si applica comunque; Security Center segnala che la cartella è scrivibile dall'utente (binari sostituibili). Non usarla in produzione.

## ARM64

Non distribuito in 1.0.0 (vedi ADR-0006).

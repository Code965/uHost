# Strumenti per Visual Studio

| File | Uso |
|---|---|
| `Attach-IisExpressSite.ps1` | Aggancia il debugger di Visual Studio ai siti IIS Express già avviati (da uHost o da Visual Studio). `-Site <nome>` per un sito, `-Site All` per tutti. Si fida solo di `devenv.exe` e `iisexpress.exe` installati in Program Files. |
| `Install-VsAttachTool.ps1` | Copia lo script in `Documents\uHost` e genera `uHost-AttachTool.vssettings`, da importare in Visual Studio per avere lo strumento esterno **"Aggancia tutti"** sul tasto **F1**. |

## Installazione (una volta per PC)

```powershell
powershell -ExecutionPolicy Bypass -File tools\vs\Install-VsAttachTool.ps1
```

Poi in Visual Studio: **Tools → Import and Export Settings → Import selected environment settings**, scegliere
`Documents\uHost\uHost-AttachTool.vssettings` e importare *External Tools* e *Keyboard*.
Lo strumento viene registrato come `Tools.ExternalCommand1`: se ci sono già altri strumenti esterni, verificare in
**Tools → Options → Environment → Keyboard** che F1 punti a "Aggancia tutti" (`-Shortcut F6` per usare un altro tasto).

## Uso

Con i siti attivi (meglio con **File → Start sites at sign-in** di uHost) e la solution aperta, premere **F1**:
Visual Studio si aggancia a tutti i processi `iisexpress.exe` dei siti. Dopo una modifica allo script nel repository,
rieseguire `Install-VsAttachTool.ps1` per aggiornare la copia in `Documents\uHost`.

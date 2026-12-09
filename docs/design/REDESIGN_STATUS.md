# Redesign uHost — stato di implementazione

Versione attuale: **bianco/verde** (tema chiaro, barra del titolo verde scuro `#0B3B2C`, accento `#15803D`, logo con segnaposto della mappa e server). Sostituisce la prima versione nero/arancione: layout, controlli e comandi sono gli stessi, cambiano token, logo, icone e testi del marchio. Gli screenshot del pacchetto non sono versionati (mostravano un account reale).

Pacchetto di design: `docs/design/uhost-redesign-green/` (IMPLEMENTATION.md, token, brand, icone, mockup).
Vincolo: **solo grafica**, nessuna funzionalità rimossa. I nuovi controlli inoltrano i comandi agli elementi originali
(`PerformClick` sui pulsanti creati da `Tasks.Fill`, stessi `LoadPage`/menu contestuali); la vecchia lista delle
funzionalità e la vecchia striscia azioni della pagina del sito restano create, popolate e nascoste.

## Dove si trova

| Parte | File |
|---|---|
| Token colore, dimensioni, font, renderer ToolStrip, caption verde scuro (DWM) | `Microsoft.Web.Management/UrbiStat/Ui/UHostTheme.cs`, `UHostToolStripRenderer.cs` |
| Controlli (IconButton, UHostButton, FilterBox, SegmentedControl, StatusPill, TitleBar, ConnectionCard) | `Microsoft.Web.Management/UrbiStat/Ui/UHostControls.cs` |
| Icone SVG incorporate (61) e renderer SVG→GDI+ (DTD vietati) | `Microsoft.Web.Management/UrbiStat/Ui/Assets/`, `SvgIcon.cs` |
| Shell: title bar, breadcrumb, pannello Connections, albero owner-draw, status bar | `JexusManager/MainForm.UHostShell.cs` |
| Pagina del sito: testata, tile Features, pannello Actions | `JexusManager/Features/Main/SitePage.UHost.cs`, `JexusManager/UrbiStat/Ui/SiteView.cs`, `FeatureCatalog.cs` |
| Tema applicato a tutte le pagine/dialog upstream | `BaseForm.OnLoad`, `MainForm.LoadInner` (`UHostTheme.Apply`) |

## Checklist (§10 di IMPLEMENTATION.md)

- [x] Colori solo da `UHostTheme` (i controlli upstream ricevono i colori via `UHostTheme.Apply`).
- [x] Title bar con logo e wordmark; icona applicazione `uhost.ico`.
- [x] Breadcrumb con voce corrente verde; pill di connessione; pulsante Refresh (stessa voce "Refresh" del menu del nodo).
- [x] Albero Connections: selezione verde, porta del sito, conteggio siti, filtro (Invio = prossima corrispondenza).
- [x] Testata del sito: stato, Browse primario, Restart, "…" (menu azioni originale), binding, app pool, percorso, scope.
- [x] Funzionalità una volta sola, per categoria, tile icona + nome + descrizione; pagine non catalogate in "Other" (nessuna nascosta).
- [x] Filtro, By category / A–Z, stato vuoto con "Clear filter", conteggi aggiornati.
- [x] Pannello Actions senza doppioni; Start/Stop abilitati secondo lo stato; comandi non classificati in "More".
- [x] Status bar con conteggio, scope e stato del sito.
- [x] Hover, focus da tastiera (anello solo dopo uso della tastiera), DPI (125% verificato).
- [x] Comandi esistenti invariati: suite di test verdi (Security 269/269, upstream entro i fallimenti noti; versione verde verificata a schermo).
- [x] Confronto visivo con `design/screenshots/main-1440.png`.

## Limiti noti / da fare

- **Ricerca globale** (title bar, Ctrl K): mostrata disabilitata, la funzione non esiste ancora (TODO in `SearchBoxStub`).
- Font: Inter/JetBrains Mono non sono installati di default; fallback a Segoe UI / Cascadia Mono / Consolas.
- Le pagine upstream (liste, griglie, group box della Start Page) usano il tema chiaro ma non il layout a tile.
- La testata mostra lo scope "Global" (unico scope gestito da uHost per l'applicationhost.config utente).

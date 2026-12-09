# uHost: brief di implementazione del redesign (versione bianco/verde)

Brief per Claude (o per chi sviluppa). Descrive il nuovo aspetto di **uHost (Host Manager)**: tema chiaro bianco/verde, barra del titolo verde scuro, nuovo logo, layout riorganizzato. **La logica dell'applicazione non cambia**: cambiano grafica, raggruppamenti e alcuni dettagli di UX.

## 0. Come procedere (per Claude)

1. **Prima di scrivere codice**, esplora il progetto e individua il framework della UI (WinForms, WPF, Avalonia, web…), dove vivono stili e colori, e come sono costruiti albero Connections, griglia delle funzionalità e pannello Actions.
2. Apri `design/mockup-main.html` e guarda `design/screenshots/`: sono il riferimento visivo. **Il mockup vince** se questo testo e il mockup divergono.
3. Porta i token di `tokens/tokens.json` nel sistema di stili del progetto (vedi §8), **in un unico posto**: niente colori hardcoded sparsi.
4. Implementa a passi piccoli, compilando e verificando dopo ognuno, in quest'ordine: tema/token → shell (title bar, breadcrumb, status bar) → pannello Connections → testata del sito → griglia Features → pannello Actions → logo e icone.
5. Non toccare la logica di business (gestione siti, binding, configurazione IIS Express). Se una funzione del mockup non esiste ancora nel codice (es. ricerca globale Ctrl K), crea solo la UI e lasciala disattivata con un `TODO`, senza inventare comportamento.
6. Alla fine, spunta la checklist del §10.

## 1. Contenuto del pacchetto

| Percorso | Cosa contiene |
|---|---|
| `design/mockup-main.html` | Schermata principale, HTML autonomo e funzionante (filtro, raggruppamento, Start/Stop). Aprilo nel browser. |
| `design/mockup-logo.html` | Logo, varianti e palette. |
| `design/screenshots/` | `main-1440.png` (stato Running), `main-stopped.png`, `main-az.png` (vista A–Z), `main-narrow-390.png` (finestra stretta), `logo.png`. |
| `design/source/` | Sorgenti originali del canvas Design (`.dc.html`, `canvas.json`). Solo riferimento. |
| `tokens/tokens.json`, `tokens/tokens.css` | Colori, font, dimensioni, raggi. |
| `brand/` | Logo SVG (mark, versione invertita, versione per la barra del titolo, versioni per 32 px e per 16–24 px), lockup con wordmark, PNG da 16 a 512 px, `uhost.ico` multi-risoluzione. |
| `icons/features/` | 22 icone SVG, una per funzionalità IIS. |
| `icons/actions/` | Icone di azioni, albero e finestra. |
| `data/features.json` | Catalogo funzionalità: nome, descrizione, categoria, file icona. |

## 2. Principi visivi

- **Tema chiaro.** Sfondo della finestra `#F6F8F7`; pannelli, card e tile bianchi `#FFFFFF`, separati da bordi sottili `#E3E8E5`.
- **Barra del titolo verde scuro `#0B3B2C`**, con testo bianco: è l'unica superficie scura.
- **Verde `#15803D` come unico accento**: pulsante primario, elemento selezionato, icone delle tile, focus, voce attiva del breadcrumb, segmento attivo. Testo sul verde sempre bianco (un verde più chiaro non avrebbe contrasto sufficiente con il bianco). Sul verde scuro della barra del titolo si usa il verde chiaro `#4ADE80` (solo per la "u" del wordmark e il focus).
- Lo stato "Running" usa lo stesso verde, ma sempre insieme alla scritta; rosso solo per Stop e chiusura finestra.
- Icone **a tratto** (stroke 1.8 px, estremità arrotondate) al posto delle icone colorate stile Windows classico.
- Font: **Inter** per la UI, **Space Grotesk** per wordmark e titoli, **JetBrains Mono** per binding, porte, percorsi e nomi di config. Se non si possono includere: Segoe UI / Segoe UI Semibold / Cascadia Mono (o Consolas).
- Angoli arrotondati: 8–12 px sui controlli, 16 px sulle card.

## 3. Struttura della finestra

```
┌ Title bar 48px (verde scuro) ───────────────────────────────────────────┐
│ [logo] uHost | Host Manager   File View Help   [ Cerca… Ctrl K ]   – □ × │
├ Breadcrumb bar 52px ────────────────────────────────────────────────────┤
│ ← →  IIS Express › Global (…) › Sites › uGeo        ● Connected · localhost  ⟳ │
├──────────────┬───────────────────────────────────────────┬───────────────┤
│ Connections  │ Testata sito (card)                        │ Actions       │
│ 272px        │ Features: toolbar + gruppi di tile         │ 280px         │
│              │ (area che si allarga)                      │               │
├──────────────┴───────────────────────────────────────────┴───────────────┤
│ Status bar 30px: ● Ready                22 features · Global · applicationhost.config · uGeo · Running │
└──────────────────────────────────────────────────────────────────────────┘
```

Solo l'area centrale si allarga. Sotto i ~1100 px il pannello Actions può andare sotto o diventare collassabile; nella versione desktop basta una larghezza minima della finestra di circa 1100 px.

## 4. Componenti

### 4.1 Title bar (48 px, `titleBar` #0B3B2C)
- Mark 26 px (`brand/uhost-mark-titlebar.svg`) + wordmark "**u**Host" (u `#4ADE80`, Host bianco, Space Grotesk 700, 17 px) + separatore verticale (bianco al 20%) + "Host Manager" (12 px, `#A7C4B8`).
- Menu File / View / Help: pulsanti piatti 32 px, testo `#CFE3DA`; all'hover sfondo bianco al 10% e testo bianco.
- Ricerca centrale (max 380 px, alta 32 px): sfondo bianco all'8%, bordo bianco al 18%, icona e placeholder `#A7C4B8`, testo bianco, badge `Ctrl K` in mono. Se la ricerca globale non esiste: solo UI con TODO.
- Controlli finestra 46×48 px, icone `#CFE3DA`; all'hover sfondo bianco al 10%, la chiusura diventa rossa `#E5484D` con icona bianca. Se l'app usa la cornice nativa di Windows, colora la caption di `#0B3B2C` (DWM) o metti logo/menu/ricerca in una barra verde scuro di 48 px sotto.

### 4.2 Breadcrumb bar (52 px, `bgApp`)
- Indietro/avanti: icon button 36 px (avanti disattivato = `textDisabled`), hover `#EAF0EC`.
- Percorso con chevron `›`; voci precedenti `textMuted` e cliccabili, voce corrente verde `#15803D` semibold.
- A destra la pill "● Connected · localhost" (bordo `border`, puntino `#16A34A`) e il pulsante Refresh.

### 4.3 Pannello Connections (272 px, bianco, bordo destro `border`)
- Intestazione "CONNECTIONS" (stile section label) + icon button 32 px: Add connection, Save, Disconnect.
- Campo "Filter connections" (34 px, icona imbuto).
- Albero: righe di 32 px, raggio 8, testo 13 px `textSecondary`, icone 16 px `textSubtle`, chevron 10 px per i nodi espandibili. Indentazione ~16 px per livello. Hover `#F1F4F2`.
  - Start Page (casa) · IIS Express (server) › Global (CONTOSO\…) (documento, testo troncato con ellipsis e tooltip) › Application Pools (livelli) · Sites (cartella, conteggio a destra) › siti (globo).
- **Sito selezionato**: sfondo `#E3F2E8`, testo `#166534` semibold, porta a destra in mono 11 px (`:8080`, colore `#3F7A57`).
- In fondo al pannello una card: "● IIS Express · localhost" + `applicationhost.config` in mono.

### 4.4 Testata del sito (card bianca, bordo `border`, raggio 16, padding 24)
- Chip icona 56 px (sfondo `#E7F4EC`, globo verde 28 px).
- Etichetta "SITE" + nome del sito (Space Grotesk 600, 32 px) + pill di stato:
  - Running: sfondo `#DCFCE7`, testo `#166534`, puntino `#16A34A`.
  - Stopped: sfondo `#EEF1EF`, testo `#3F4A44`, puntino `#66706B`.
- Pulsanti: **Browse :&lt;porta&gt;** (primario verde con testo bianco, apre il binding nel browser), Restart (secondario), "…" (menu con le altre azioni).
- Griglia di dettagli (celle `#FAFBFA` separate da linee di 1 px `border`): Binding · Application pool · Physical path · Config scope. Valori in mono 13 px, che vanno a capo invece di essere troncati. **Valori reali dal modello del sito**: quelli nel mockup sono d'esempio.

### 4.5 Features (sostituisce la griglia di icone IIS)
- Toolbar: titolo "Features" (Space Grotesk 20) + conteggio nella pill; a destra il campo "Filter features" (38 px) e un controllo segmentato **By category | A–Z** (voce attiva verde con testo bianco, inattiva `#3F4A44`).
- **Ogni funzionalità compare una volta sola** (nella versione attuale la sezione "IIS" è ripetuta due volte).
- Raggruppamento per categoria (ordine fisso), con intestazione in stile section label + conteggio + linea orizzontale:
  1. HTTP Features: Default Document, Directory Browsing, Error Pages, HTTP Redirect, HTTP Response Headers, MIME Types
  2. Security: Authentication, Authorization Rules, IP Address and Domain Restrictions, ISAPI and CGI Restrictions, Request Filtering, SSL Settings
  3. Performance: Compression, Output Caching
  4. Health & Diagnostics: Failed Request Tracing, Logging
  5. Application Development: ASP, CGI, Handler Mappings, ISAPI Filters, Modules, URL Rewrite

  Il catalogo completo, con descrizioni e icone, è in `data/features.json`.
- **Tile**: griglia a colonne automatiche (larghezza minima 220 px, gap 12), altezza minima 76, padding 14, raggio 12, sfondo bianco, bordo `border`. A sinistra il chip icona 36 px (`#E7F4EC`, icona verde 18 px); a destra nome (14 px semibold) e descrizione (12 px `textMuted`). Hover: bordo verde e sfondo `#F1F8F3`. Clic / Invio = apre la pagina della funzionalità, come oggi.
- Comportamento:
  - Il filtro cerca in nome, descrizione e categoria (senza distinguere maiuscole), in tempo reale; i gruppi vuoti spariscono; il conteggio si aggiorna (anche nella status bar).
  - A–Z: un solo gruppo "All features, A–Z" in ordine alfabetico.
  - Nessun risultato: riquadro tratteggiato "No features match "…"" con il pulsante "Clear filter".
  - Facoltativo: ricordare tra le sessioni la scelta By category / A–Z.

### 4.6 Pannello Actions (280 px, bianco, bordo sinistro `border`)
Doppioni rimossi (nell'originale Explore/Edit Site comparivano due volte). Ordine:
1. **Card "Manage website"**: tre pulsanti uguali, alti 56 (sfondo `#F4F6F5`, icona sopra, etichetta sotto): Restart (icona verde), Start (triangolo `#16A34A`), Stop (quadrato rosso). **Start disattivato se il sito è avviato, Stop disattivato se è fermo** (opacità 0.38). Sotto: "Browse localhost  *:8080" e "Advanced Settings…".
2. **Edit site**: Explore, Edit Permissions…, Bindings…, Basic Settings…, View Applications, View Virtual Directories.
3. **Configure**: Failed Request Tracing…, Limits…
4. **Troubleshooting**: Binding Diagnostics, ASP.NET Core Diagnostics, Project Diagnostics.
5. In fondo: Help.

Righe da 36 px, icona 16 px `textSubtle` + testo 13 px `textSecondary`; all'hover sfondo `#F1F8F3`, testo `#0B3B2C` e icona verde. Ogni voce mantiene il comando che ha oggi.

### 4.7 Status bar (30 px, bianco, bordo superiore `border`)
"● Ready" (puntino verde) a sinistra; a destra il numero di funzionalità visibili, lo scope della config in mono e "&lt;sito&gt; · Running/Stopped".

## 5. Stati e interazioni

| Elemento | Hover | Focus da tastiera | Selezionato / attivo | Disattivato |
|---|---|---|---|---|
| Icon button | sfondo `#EAF0EC` | outline verde 2 px, offset 2 | — | `textDisabled` |
| Menu e controlli finestra (barra del titolo) | sfondo bianco al 10%, testo bianco | outline `#4ADE80` | — | — |
| Riga dell'albero | sfondo `#F1F4F2` | outline verde | sfondo `#E3F2E8`, testo `#166534` | — |
| Tile funzionalità | bordo verde, sfondo `#F1F8F3` | outline verde | — | — |
| Riga azione | sfondo `#F1F8F3`, icona verde | outline verde | — | — |
| Pulsante primario | `#166534` | outline verde | — | — |
| Pulsante secondario | bordo verde | outline verde | — | — |
| Segmentato | — | outline verde | sfondo verde, testo bianco | — |
| Start/Stop/Restart | bordo verde | outline verde | — | opacità 0.38 |
| Campi di testo | — | bordo verde | — | — |

Lo stato Running/Stopped del sito guida insieme: la pill nella testata, l'abilitazione di Start/Stop e il testo nella status bar.

## 6. Logo

- **Mark**: quadrato arrotondato verde (raggio 12 su 48) con un segnaposto bianco della mappa che contiene un piccolo server (due barre con un LED ciascuna): hosting per un luogo sulla mappa.
- File in `brand/`:
  - `uhost-mark.svg`: principale (verde `#15803D`), su fondi chiari.
  - `uhost-mark-reversed.svg`: quadrato bianco con segnaposto verde, per fondi verdi.
  - `uhost-mark-titlebar.svg`: verde più chiaro `#16A34A`, per il verde scuro della barra del titolo.
  - `uhost-mark-32.svg`: barre più spesse, senza LED, per 32 px.
  - `uhost-mark-small.svg`: per 16–24 px (una sola barra).
  - `uhost-lockup-light.svg` / `uhost-lockup-dark.svg`: mark + wordmark, su bianco e su verde scuro. Il testo è SVG `<text>` con Space Grotesk: per un uso affidabile fuori dall'app, converti il testo in tracciati.
  - `png/uhost-{16…512}.png` e `uhost.ico` (16–256): icona dell'applicazione/eseguibile, taskbar, favicon.
- Wordmark: "u" verde + "Host" nel colore del testo (su verde scuro: "u" `#4ADE80`, "Host" bianco), Space Grotesk 700, letter-spacing −0.02/−0.03em.

## 7. Icone

- `icons/features/<slug>.svg`: 24×24, `stroke="currentColor"`, tratto 1.8. Ricolorale tramite il colore del testo/primo piano (verde nelle tile).
- `icons/actions/*.svg`: azioni, albero, finestra. `start.svg` e `stop.svg` hanno il riempimento colorato già impostato.
- Se il framework non gestisce SVG nativamente (es. WinForms), rasterizzale a 16/18/20/24/32 px (anche a 2× per DPI alti) oppure usa una libreria SVG. Non sostituirle con icone emoji o stock di stile diverso.

## 8. Come portare i token

- **Web / Blazor / WebForms**: importa `tokens/tokens.css` e usa le variabili `--uh-*`.
- **WPF / Avalonia**: crea un `ResourceDictionary` (es. `Themes/UHostLight.xaml`) con `Color` + `SolidColorBrush` per ogni token (`UhAccent`, `UhBgApp`…) e stili/template per Button (primary, secondary, icon, control), TextBox, TreeViewItem, ToggleButton segmentato, e una tile come `Button` con template. Le icone come `Geometry`/`Path` dai `d` degli SVG.
- **WinForms**: una classe statica `UHostTheme` con i `Color` e i `Font` (fallback Segoe UI / Cascadia Mono), renderer personalizzati (`ToolStripProfessionalRenderer` con `ProfessionalColorTable` per il menu verde scuro e le toolbar chiare), `TreeView` disegnato da codice (`DrawMode = OwnerDrawAll`) per righe, selezione verde e badge della porta, un `FlowLayoutPanel` o `TableLayoutPanel` di UserControl "FeatureTile" per la griglia; caption della finestra in `#0B3B2C` via `DwmSetWindowAttribute(DWMWA_CAPTION_COLOR)` (Windows 11) se si mantiene la cornice nativa.
- Font: se Inter / Space Grotesk / JetBrains Mono (licenza SIL OFL) non si possono distribuire, usa i fallback indicati in `tokens.json`.

## 9. Accessibilità

- Contrasto: testo normale almeno 4.5:1 (i colori dei token lo rispettano già sugli sfondi previsti). Non usare un verde più chiaro di `#15803D` sotto testo bianco, né testo verde chiaro su bianco.
- Tutto raggiungibile da tastiera, con focus visibile (outline verde; `#4ADE80` nella barra del titolo).
- I pulsanti con sola icona hanno un nome accessibile o un tooltip (Back, Forward, Refresh, Add connection, Save, Disconnect, More site actions, controlli finestra).
- Lo stato non è affidato solo al colore: la pill riporta anche il testo "Running"/"Stopped".

## 10. Checklist di accettazione

- [ ] Nessun colore hardcoded fuori dal tema/token.
- [ ] Barra del titolo verde scuro con logo e wordmark; icona dell'app sostituita da `uhost.ico`.
- [ ] Breadcrumb con la voce corrente in verde; pill di connessione.
- [ ] Albero Connections con selezione verde e porta del sito.
- [ ] Testata del sito con stato, Browse primario, Restart, dettagli reali (binding, app pool, percorso, scope).
- [ ] Funzionalità mostrate **una volta sola**, in 5 categorie, con tile icona + nome + descrizione.
- [ ] Filtro e By category / A–Z funzionanti; stato vuoto con "Clear filter"; conteggi aggiornati.
- [ ] Pannello Actions senza doppioni, nell'ordine del §4.6; Start/Stop abilitati secondo lo stato.
- [ ] Status bar con conteggio, scope e stato del sito.
- [ ] Hover e focus come nella tabella del §5.
- [ ] Ogni comando esistente funziona come prima (nessuna regressione).
- [ ] Confronto visivo con `design/screenshots/main-1440.png` a 1440 px di larghezza.

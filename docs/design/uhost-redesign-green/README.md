# uHost redesign (bianco/verde): pacchetto per l'implementazione

Nuova grafica di **uHost (Host Manager)**: tema chiaro bianco/verde con barra del titolo verde scuro, nuovo logo (segnaposto della mappa con server), layout riorganizzato (funzionalità raggruppate e senza doppioni, azioni ordinate, stato del sito in evidenza).

## Come usarlo con Claude

1. Copia la cartella `uhost-redesign-green/` nella root del progetto (o in `docs/`).
2. Apri Claude Code nel progetto e incolla il prompt di `PROMPT.md`.

## Cosa c'è dentro

- `IMPLEMENTATION.md`: il brief completo (layout, componenti, stati, logo, icone, come portare i token, checklist).
- `design/`: mockup HTML apribili nel browser e screenshot di riferimento.
- `tokens/`: colori, font e misure (`tokens.json`, `tokens.css`).
- `brand/`: logo in SVG, PNG da 16 a 512 px e `uhost.ico`.
- `icons/`: 22 icone delle funzionalità + icone di azioni, albero e finestra (SVG).
- `data/features.json`: catalogo delle funzionalità con categoria, descrizione e icona.

Nota: Application pool e Physical path nei mockup sono valori d'esempio.

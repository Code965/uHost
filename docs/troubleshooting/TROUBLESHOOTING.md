# Troubleshooting

## uHost

| Sintomo | Causa probabile | Soluzione |
|---|---|---|
| "uHost denied Read/Write access to '…'" | percorso non autorizzato (Default Deny) o protetto | Security Center → *Authorized paths*; aggiungere la cartella progetto; se è in Desktop/Downloads spostare il progetto in `C:\Development` |
| "…traverses a symbolic link, junction or mount point" | cartella collegata (junction, OneDrive, SUBST) | usare il percorso reale o chiedere a IT `AllowReparsePoints` |
| "Network (UNC) paths are disabled by policy" | progetto su share di rete | copiare in locale |
| "…multiple hard links…" | il file è un hard link | rimuovere il link e usare un file normale |
| Nessuna richiesta di accesso, solo negazione | `AllowUserPathRules=false` o regola deny aziendale | contattare IT |
| Link di documentazione non si apre | `AllowExternalLinks=false` | l'URL è negli appunti: incollarlo nel browser |
| "requires administrative rights, which are disabled…" | operazione HTTP.sys/certificati | chiedere a IT; preferire binding localhost |
| Security Center: "Enterprise policy rejected" | `policy.json` o cartella scrivibili da utenti | IT: correggere le ACL |
| Errore inatteso | — | report mascherato in `%LOCALAPPDATA%\UrbiStat\uHost\crash` |
| uHost non si avvia | .NET Desktop Runtime 10 mancante | `Test-uHostPrerequisites.ps1`; installare il runtime |

## IIS Express

| Sintomo | Causa | Soluzione |
|---|---|---|
| "No trusted IIS Express installation was found" | IIS Express non installato o non firmato/fuori Program Files | installare IIS Express 10; installazioni custom solo via `AdditionalIisExpressInstallPaths` |
| "IIS Express terminated during startup" + "Failed to register URL" | porta occupata o riservata | Binding Diagnostics; `netsh int ipv4 show excludedportrange protocol=tcp` (lettura); cambiare porta |
| "This site has a binding that IIS Express can only open with administrative rights" | binding su IP/host non localhost | usare `*:<porta>:localhost` |
| "would expose the site to the network" | binding non locale | idem, o policy aziendale |
| Stop chiede conferma | sito avviato da Visual Studio | confermare solo se si vuole chiudere la sessione di VS |
| Sito x86 non parte | IIS Express x86 non installato | installare IIS Express (include x86) |

## Errori HTTP

| Codice | Significato tipico in IIS Express | Verifica |
|---|---|---|
| 400 Bad Request | host header diverso dal binding (es. nome macchina invece di localhost) | usare `http://localhost:<porta>/` |
| 401 Unauthorized | autenticazione richiesta (Windows/Basic) o anonima disabilitata | Feature *Authentication*; `web.config` `<authorization>` |
| 403 Forbidden | directory browsing disabilitato senza default document, request filtering, ACL NTFS | *Default Document*, *Directory Browsing*, *Request Filtering* |
| 404 Not Found | percorso fisico errato (non punta alla cartella con il web.config principale), handler mancante, estensione bloccata | *Basic Settings* del sito, *Handler Mappings*, *MIME Types* |
| 500 Internal Server Error | eccezione applicativa | abilitare errori dettagliati in sviluppo (`<customErrors mode="Off" />`), log IIS Express |
| 500.19 | `web.config` non valido o sezione bloccata (`overrideModeDefault="Deny"`) / modulo non installato (es. URL Rewrite, ANCM) | messaggio con numero di riga; correggere XML; sbloccare la sezione in `applicationhost.config` |
| 500.21 / 500.22 / 500.23 | modulo/handler non riconosciuto o config ASP.NET non compatibile con pipeline Integrated | usare `Clr4ClassicAppPool` o migrare `httpModules/httpHandlers` in `system.webServer` |
| 502.5 / 500.30 | ASP.NET Core non avviato | ASP.NET Core Diagnostics; compilare il progetto prima |
| "Could not load file or assembly … incorrect format" | architettura (DLL 32 bit su IIS Express x64) | *Enable 32-Bit Applications* nel pool |

## Configurazioni XML

- "Configuration file is not well-formed XML": correggere il file (uHost non lo modifica). Ripristinare un backup se necessario.
- "DTD is prohibited": i file di configurazione IIS non devono contenere `<!DOCTYPE>`; uHost li rifiuta per sicurezza (XXE).
- Disco pieno / file bloccato in salvataggio: il file originale resta intatto; liberare spazio o chiudere il programma che lo blocca e riprovare.

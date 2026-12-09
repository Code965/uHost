# Feature matrix — uHost 1.0.0

Legenda: ✅ supportato · ⚠️ con limitazioni · ❌ non disponibile · — non applicabile. "Test": U = unit/security, E = end-to-end IIS Express, UP = test upstream, M = smoke manuale, N = non testato.

| Funzionalità | Jexus Manager | IIS Express | uHost 1.0.0 | Limitazioni | Privilegi | Rischi | Test |
|---|---|---|---|---|---|---|---|
| Configurazione globale IIS Express | ✅ | ✅ | ✅ | Documents risolta via API | nessuno | — | M |
| applicationHost.config personalizzato | ✅ | ✅ | ✅ | percorso da autorizzare | nessuno | — | E |
| Solution VS (`.vs`) / Rider (`.idea`) | ✅ | ✅ | ✅ | config generata dall'IDE | nessuno | — | UP/N |
| Connessioni multiple, nomi, rimozione senza cancellazione | ✅ | — | ✅ | elenco senza credenziali | nessuno | — | M |
| Creazione/modifica/eliminazione siti | ✅ | ✅ | ✅ | backup automatico | nessuno | — | E, UP |
| Start/Stop/Restart sito | ✅ (cmd + helper, runas) | ✅ | ✅ | binding admin rifiutati; stop di processi altrui con conferma | nessuno | basso | E |
| Browse | ✅ | ✅ | ✅ | loopback | nessuno | — | M |
| Applicazioni e directory virtuali | ✅ | ✅ | ✅ | — | nessuno | — | E, UP |
| Binding HTTP localhost | ✅ | ✅ | ✅ | — | nessuno | — | E |
| Binding HTTPS localhost | ✅ | ✅ (cert. sviluppo, porte 44300-44399) | ⚠️ | nessuna installazione certificati; mapping SSL nuovi richiedono admin (gate) | admin per nuovi mapping | — | N |
| Binding IP/host di rete, wildcard | ✅ (+ URL ACL Everyone automatica) | ⚠️ admin | ❌ di default | abilitabile solo da policy + elevazione | admin | esposizione | U, E |
| Rilevamento porte occupate / duplicati | ✅ | — | ✅ | Binding Diagnostics + errore di avvio | nessuno | — | E |
| Application Pool (runtime/pipeline, 32-bit) | ✅ | ⚠️ solo logico | ✅ | identità, recycling, WAS non applicabili | nessuno | — | E |
| IIS Express x86 / x64 | ✅ | ✅ | ✅ | x86 tramite *Enable 32-Bit* | nessuno | — | E |
| Web Forms VB.NET / C#, CLR v4, Integrated/Classic | ✅ | ✅ | ✅ | uHost non compila | nessuno | — | E |
| Default Document, MIME, Handlers, Modules, Response Headers, HTTP Redirect, Error Pages, Authentication, Authorization, Request Filtering, IP Security, Directory Browsing, ISAPI/CGI, Classic ASP, FastCGI, Caching, Compression, Logging, Failed Request Tracing, URL Rewrite | ✅ | ✅ (moduli inclusi in IIS Express) | ✅ | scrittura via SFAL; alcune sezioni richiedono sblocco in applicationHost | nessuno | — | UP |
| ISAPI Filters | ✅ | ⚠️ | ✅ | — | nessuno | moduli nativi | UP |
| HTTP API (URL ACL, SSL bindings) — lettura | ✅ | — | ✅ | — | nessuno | — | M |
| HTTP API — modifica/eliminazione | ✅ (runas) | — | ⚠️ disabilitato | `AllowElevation` + conferma | admin | alta | U |
| Server Certificates | ✅ | — | ❌ | richiede LocalMachine store; chiavi private su disco | admin | alta | — |
| Binding Diagnostics | ✅ | — | ✅ | DNS locale | nessuno (porte escluse: admin) | — | M |
| SSL Diagnostics | ✅ | — | ✅ | dettagli chiave privata solo admin | nessuno | — | N |
| Visual Studio Diagnostics | ✅ | — | ✅ | lettura diretta file progetto (residuo) | nessuno | — | N |
| ASP.NET Core Diagnostics | ✅ (online) | — | ✅ offline | snapshot release .NET incluso | nessuno | — | N |
| PHP Diagnostics | ✅ | — | ⚠️ sola lettura | fuori perimetro | nessuno | — | N |
| PHP Manager | ✅ | — | ❌ | fuori perimetro | — | — | UP |
| ASP.NET Core launch (ANCM env) | ✅ + build automatica | ✅ | ⚠️ | solo progetti già compilati | nessuno | — | N |
| Jexus web server | ✅ (`--jexus`) | — | ❌ | rimosso | — | alta | — |
| IIS completo (locale) | ✅ (admin) | — | ❌ | futuro modulo | admin | — | — |
| Server remoti | ✅ (Jexus) | — | ❌ | futuro | — | — | — |
| Update check | ✅ GitHub | — | ❌ | release aziendali | — | — | — |
| Run as administrator | ✅ | — | ❌ | least privilege | — | — | M |
| CLI appcmd | ✅ (IIS + IIS Express) | — | ⚠️ solo `/mode:iisexpress` | stessa policy | nessuno | — | UP |
| Security Center, richiesta accesso, backup/ripristino, audit log | ❌ | — | ✅ | — | nessuno | — | U, E, M |
| Tema chiaro bianco/verde (redesign uHost), alto contrasto | ❌ | — | ✅ / ⚠️ | tema chiaro bianco/verde con barra del titolo verde scuro su tutta l'app (1.1); alto contrasto non verificato | — | — | M |
| DPI elevati | ⚠️ | — | ⚠️ | `AutoScaleMode.Dpi` nei nuovi dialog | — | — | M |
| Accessibilità/tastiera | ⚠️ | — | ⚠️ | tasti di accesso e Esc/Enter nei nuovi dialog; F5 in Security Center | — | — | M |

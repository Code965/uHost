# uHost — Host Manager

**Secure Web Server Management** · Versione 1.0.0 (release candidate tecnico, non firmato)

uHost permette agli sviluppatori di gestire **IIS Express in locale** (siti, binding, application pool, moduli, diagnostiche) senza aprire Visual Studio e **senza privilegi amministrativi**, con:

- **Default Deny** sul file system: uHost legge/scrive solo configurazioni autorizzate (policy aziendale prevalente, richieste di accesso granulari);
- **nessuna comunicazione esterna** (niente telemetria, update check, download);
- **nessuna elevazione** di default, nessuna shell, IIS Express verificato (firma Microsoft) e avviato senza ereditare handle o segreti;
- **audit log** strutturato e mascherato, **backup cifrati** con scrittura atomica e ripristino;
- **Security Center** che mostra in modo onesto quali protezioni sono attive e a quale livello (applicazione o sistema operativo).

uHost **non** sostituisce MSBuild, i compilatori o il debugger e non è una sandbox: IIS Express e l'applicazione ospitata girano con l'identità dello sviluppatore, contenuti in un Job Object di Windows (ciclo di vita) ma senza isolamento dei file. Le opzioni di isolamento imposte dal sistema operativo sono misurate in [WINDOWS_ISOLATION](docs/security/WINDOWS_ISOLATION.md).

> uHost è derivato dal progetto open source **[Jexus Manager](https://github.com/jexuswebserver/JexusManager)** di Lex Li / LeXtudio (licenza MIT). Il copyright originale è mantenuto in [`LICENSE.md`](LICENSE.md); i componenti di terze parti sono in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) e `JexusManager/ThirdPartyNotices.txt`.

## Avvio rapido (sviluppo)

```powershell
dotnet build JexusManager.slnx -c Release
.\JexusManager\bin\Release\net10.0-windows10.0.17763.0\uHost.exe
```

Pacchetto completo (ZIP, MSI, SBOM, SHA-256): `powershell -ExecutionPolicy Bypass -File build\build.ps1 -Msi`.

## Documentazione

| Argomento | Documento |
|---|---|
| **Presentazione del progetto** | [docs/PRESENTATION.md](docs/PRESENTATION.md) |
| Guida utente | [docs/user-guide/USER_GUIDE.md](docs/user-guide/USER_GUIDE.md), [IIS_EXPRESS_GUIDE](docs/user-guide/IIS_EXPRESS_GUIDE.md), [BACKUP_AND_RESTORE](docs/user-guide/BACKUP_AND_RESTORE.md) |
| Installazione | [docs/installation/INSTALLATION_GUIDE.md](docs/installation/INSTALLATION_GUIDE.md) |
| Configurazione e policy | [docs/configuration/CONFIGURATION_GUIDE.md](docs/configuration/CONFIGURATION_GUIDE.md) |
| Sicurezza | [SECURITY_GUIDE](docs/security/SECURITY_GUIDE.md), [SECURITY_AUDIT](docs/security/SECURITY_AUDIT.md), [THREAT_MODEL](docs/security/THREAT_MODEL.md), [RISK_REGISTER](docs/security/RISK_REGISTER.md), [WINDOWS_ISOLATION](docs/security/WINDOWS_ISOLATION.md) |
| Architettura e decisioni | [docs/architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md), [docs/decisions](docs/decisions) |
| Sviluppo, build, test | [DEVELOPER_GUIDE](docs/development/DEVELOPER_GUIDE.md), [BUILD_GUIDE](docs/development/BUILD_GUIDE.md), [TESTING_GUIDE](docs/testing/TESTING_GUIDE.md) |
| Rilascio | [DEPLOYMENT_GUIDE](docs/deployment/DEPLOYMENT_GUIDE.md), [UPSTREAM_MAINTENANCE](docs/development/UPSTREAM_MAINTENANCE.md) |
| Stato e requisiti | [IMPLEMENTATION_STATUS](docs/IMPLEMENTATION_STATUS.md), [PROJECT_REQUIREMENTS](docs/PROJECT_REQUIREMENTS.md), [FEATURE_MATRIX](docs/FEATURE_MATRIX.md), [ROADMAP](docs/ROADMAP.md) |
| Problemi | [TROUBLESHOOTING](docs/troubleshooting/TROUBLESHOOTING.md) |

Segnalazione vulnerabilità: [SECURITY.md](SECURITY.md). Contributi: [CONTRIBUTING.md](CONTRIBUTING.md). Modifiche: [CHANGELOG.md](CHANGELOG.md).

## Grafica e icone

Interfaccia chiara bianco/verde con barra del titolo verde scuro e logo uHost (quadrato verde arrotondato con pin di mappa bianco contenente un piccolo server) dal pacchetto di redesign `docs/design/uhost-redesign-green/` ([docs/design/REDESIGN_STATUS.md](docs/design/REDESIGN_STATUS.md)); icone SVG incorporate nell'eseguibile. Le icone delle pagine interne ereditate dal progetto upstream restano quelle Tango (Tango MIME Icons, CC BY-SA 3.0; Tango Icons, Public Domain).

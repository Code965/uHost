# Roadmap

Le voci future non sono implementate nella 1.0.0 e richiedono ciascuna una security review.

## 1.0.x (stabilizzazione)
- Firma della release con certificato aziendale (R-08) e validazione IT (M18).
- Pin delle GitHub Actions a SHA, attivazione CI (R-09).
- Verifiche manuali in VM: Process Monitor, TCPView offline, install/uninstall MSI (SECURITY_GUIDE).
- Test E2E aggiuntivi: più configurazioni contemporanee, progetti 4.6.2/4.8 con targeting pack (HTTPS, autenticazione Windows e Web Forms precompilati: fatti nel 1.1).

## 1.1 (branch `feature/hardening-1.1`; stato dettagliato in IMPLEMENTATION_STATUS)
- Fatto: migrazione degli accessi residui (R-1.1); rimozione fisica di Jexus, PHP, IIS completo, Server Certificates e dipendenze (D-01..D-06); Job Object kill-on-close per `iisexpress.exe`; helper privilegiato ridotto e log mascherato (R-11); CLI su `SecureProcessLauncher`; laboratorio di isolamento + Operating System Enforcement Tests; E2E HTTPS/Windows auth/Web Forms precompilati; script di hardening reversibili.
- Da fare nella 1.1: esecuzione degli script e dei test di identità dedicata in VM autorizzata; verifica del traffico di IIS Express (telemetria VS).
- Fatto anche: redesign grafico con tema chiaro bianco/verde e barra del titolo verde scuro (docs/design/REDESIGN_STATUS.md) e revisione di sicurezza completa del 2026-12-09.
- Rinviati: accessibilità/alto contrasto; ricerca globale (Ctrl K); CLI uHost dedicata (`uhost list|status|start|stop|backup|diag`).

## 1.2 (proposta, richiede approvazione)
- Restricted Token per IIS Express come opzione di policy (disattivata di default), con ACE `RESTRICTED` gestite da uHost sulle cartelle autorizzate (WINDOWS_ISOLATION §4.4).

## 1.2+
- Broker privilegiato come servizio (operazioni enumerate per URL ACL/SSL binding su localhost dell'utente), installabile da IT.
- Estensione VS Code uHost (che usa la CLI, senza servizi esterni).
- Gestione certificati di sviluppo HTTPS senza modificare il trust store di sistema.
- Monitoraggio processi e porte avanzato; versioning avanzato delle configurazioni (diff 3-way, tag).
- Inoltro audit a SIEM / Windows Event Log.

## Moduli futuri (separati, disabilitati di default)
- IIS completo locale (richiede admin → broker).
- Server remoti autorizzati (mTLS, Entra ID).
- Node.js, Python, altri web server.
- Gestione centralizzata dei progetti / integrazioni aziendali.

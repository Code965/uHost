# Backup e ripristino

## Funzionamento

1. Prima di ogni scrittura su un file di configurazione (applicationHost.config, web.config, configSource, connessioni), `SecureFileService` legge il contenuto attuale e chiede a `BackupManager` di salvarlo.
2. Il backup è cifrato con **DPAPI (CurrentUser)** e salvato in `%LOCALAPPDATA%\UrbiStat\uHost\backups\<nomefile>-<hash percorso>\<timestamp>-<id>.bak.dpapi` con un file `.json` di metadati: percorso originale, data/ora UTC, utente, progetto, operazione (mascherata), SHA-256, dimensione, manuale/automatico.
3. Se il backup fallisce, **la modifica non viene eseguita** (fail secure).
4. La nuova versione viene scritta in modo **atomico**: file temporaneo nella stessa cartella → flush su disco → verifica SHA-256 → `File.Replace`. Un'interruzione lascia intatto il file originale. File bloccati (Visual Studio, IIS Express, antivirus): fino a 5 tentativi con attesa crescente, poi errore esplicito.
5. Retention: per ogni file si mantengono le ultime `BackupRetentionCount` versioni automatiche (default 50) entro `BackupRetentionDays` (default 90). Gli **snapshot manuali** non vengono eliminati automaticamente; il backup più recente è sempre conservato.

## Uso (Help → Configuration Backups)

| Azione | Effetto |
|---|---|
| Compare with current... | differenze riga per riga (LCS) tra backup e file attuale, solo a video |
| Restore selected... | conferma → backup dello stato corrente → ripristino atomico → verifica SHA-256 → audit `Backup.Restored`. Riavviare i siti che usano il file |
| Manual snapshot of a file... | backup manuale di un file autorizzato |
| Delete selected... | eliminazione permanente con conferma e audit |

## Sicurezza

- I backup possono contenere connection string: cartella con ACL owner-only e cifratura. `EncryptBackups` può essere forzato dalla policy aziendale (l'utente non può disattivarlo se impostato da IT).
- Il contenuto dei file **non** viene mai scritto nei log (solo hash e dimensione).
- uHost non copia mai i sorgenti applicativi: solo i file di configurazione che modifica.
- Un backup corrotto (hash diverso) viene rifiutato.

## Limiti

- I backup sono per-utente: non sono condivisi tra postazioni né leggibili da altri account.
- Le modifiche fatte da altri strumenti (Visual Studio, editor) non generano backup; usare uno snapshot manuale prima di interventi esterni.

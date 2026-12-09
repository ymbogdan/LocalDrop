# LocalDrop

LocalDrop sposta file tra un PC Windows e un telefono, oppure tra due computer, sulla rete locale. Il telefono usa il browser. Non c’è un account e i file non passano da un cloud.

![Nebula](backgrounds/Nebula-example.png)

## Installazione

Apri `dist\LocalDrop.exe`.

La prima volta LocalDrop chiede la cartella di installazione. Puoi cambiarla e puoi aggiungere un collegamento sul desktop e nel menu Start. Alle aperture successive si apre direttamente la finestra già installata.

Per aggiornare, apri il nuovo `LocalDrop.exe`. Sostituisce la copia installata e ricorda la cartella già scelta. Impostazioni, chiavi e certificato restano in `%APPDATA%\LocalDrop`.

Serve Windows 10 o 11. Il telefono deve essere sulla stessa rete del PC: Wi‑Fi dello stesso router, oppure cavo con l’hotspot personale del telefono acceso. Il solo cavo USB non basta, perché il browser ha bisogno di un indirizzo di rete.

## Come si usa

All’avvio scegli come collegarti.

**Crea** apre questo computer per un telefono. Compare l’indirizzo HTTPS, il codice a 8 cifre e il QR. Inquadri il QR con la fotocamera del telefono e si apre la pagina nel browser. Safari su iPhone e Chrome su Android usano la stessa pagina: non c’è un’app da installare.

Il browser avvisa che la connessione non è privata. È normale: il certificato è creato su questo PC per la rete locale. Continua sulla pagina. Non disattivare HTTPS.

Se il QR è già stato usato, inserisci sul telefono il codice a 8 cifre mostrato sul computer.

Quando un telefono è collegato, la barra diventa **Connesso**. Un clic su quella scritta mostra un QR nuovo, per un altro telefono, senza staccare il primo. Il codice numerico nel frattempo si rinnova.

**Connettiti** entra in un altro computer. Inserisci le 8 cifre che vedi su quel PC: all’ultima cifra il collegamento parte da solo. File, appunti e attività compaiono solo dopo che il collegamento è riuscito.

La lingua si cambia con **EN / IT** in alto. La scelta resta salvata.

## Dal telefono al computer

1. Sul telefono scegli i file e inviali.
2. Sul PC compaiono sotto **Dal telefono**. Se sono più di uno, il primo resta visibile e gli altri si aprono da **Altri file**.
3. La cartella di destinazione è la riga del percorso: un clic apre la scelta della cartella.
4. **Salva selezionati** scrive i file in quella cartella. **Elimina** li toglie dalla lista, senza copiarli.

Il file salvato è l’originale, con data e metadati. Non c’è un secondo download.

## Dal computer al telefono

1. In **Verso il telefono** premi **Scegli file**. Puoi scegliere anche una cartella: parte come un unico archivio e sul PC viene riaperta come cartella.
2. **Invia** è verde solo quando c’è qualcosa da mandare. **Svuota** è rosso solo quando c’è qualcosa da togliere. Senza file restano grigi e non si cliccano.
3. Sul telefono apri la pagina e scarica il file. Per una foto o un video, **Salva in Foto** usa la condivisione del sistema e mette il file in galleria alla qualità originale.

Puoi anche trascinare i file sulla finestra di LocalDrop.

## Appunti e attività

**Appunti** è sempre attivo. Un testo scritto sul PC arriva sul telefono e uno scritto sul telefono arriva sul PC. I testi in attesa si cancellano da soli: i minuti si impostano in Impostazioni, da 1 a 240, e il valore iniziale è 5. Il testo originale che hai copiato sul telefono o sul PC non viene toccato.

**Attività** è l’ultimo riquadro. Si apre e si chiude, e mostra i trasferimenti in corso, con pausa, annulla, velocità e tempo restante.

## Temi

Il tema si sceglie in fondo alle Impostazioni. Nebula è quello iniziale. La scelta resta dopo la chiusura.

| Nebula | Crimson | Sapphire |
| --- | --- | --- |
| ![Nebula](backgrounds/Nebula-example.png) | ![Crimson](backgrounds/Crimson-example.png) | ![Sapphire](backgrounds/Sapphire-example.png) |

| Purple Rain | Moon | Tiffany |
| --- | --- | --- |
| ![Purple Rain](backgrounds/PurpleRain-example.png) | ![Moon](backgrounds/Moon-example.png) | ![Tiffany](backgrounds/Tiffany-example.png) |

C’è anche Jungle, verde. Lo sfondo di ogni tema è l’immagine originale, non un gradiente disegnato.

## Cosa tiene in memoria

* Tema e lingua
* Cartella di download
* Nome del dispositivo
* Certificato, chiavi e computer già associati, in `%APPDATA%\LocalDrop`

La chiave privata è protetta con Windows DPAPI e non va copiata nel progetto.

## Rete

Funziona se il PC è via cavo e il telefono è sul Wi‑Fi dello stesso router, sulla stessa sottorete.

La pagina accetta solo indirizzi della rete locale del PC. Un indirizzo esterno viene rifiutato. Il codice a 8 cifre è un secondo controllo, sulla stessa rete.

| Porta | Uso |
| --- | --- |
| 47823 | Pagina del telefono, HTTPS |
| 47821 | Ricerca tra computer, UDP |
| 47822 | Canale TLS tra due PC |

Windows Firewall deve consentire LocalDrop in ingresso, anche sul profilo Pubblico quando la rete è l’hotspot del telefono.

## Sicurezza

La pagina del telefono è HTTPS. Il certificato è autofirmato per l’indirizzo locale di questo computer, quindi Safari e Chrome mostrano un avviso la prima volta. Il QR porta un ticket breve e l’impronta del certificato. Il ticket serve ad aprire la pagina attraverso l’avviso, poi viene ritirato. Da lì la sessione è un cookie.

I file in arrivo sono salvati con un nome interno casuale. Il nome visibile viene applicato solo quando li salvi nella cartella che hai scelto.

## Da sorgente

Serve Python 3.13.

```text
pip install -r requirements.txt
python -m app.main
```

Per ricreare l’eseguibile:

```text
python -m PyInstaller --noconfirm LocalDrop.spec
```

L’exe e la cartella `build` non fanno parte del repository. Si ricostruiscono in locale.

I test:

```text
python -m unittest discover -s tests
```

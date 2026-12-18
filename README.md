# LocalDrop

LocalDrop moves files between a Windows PC and a phone, or between two computers, on the local network. The phone uses its browser. There is no account, and files do not go through a cloud.

![Nebula](backgrounds/Nebula-example.png)

## Install

The file to publish, and the file to open, is `target\release\LocalDrop.exe`. That executable is the installer.

On a PC that does not already have Microsoft Edge WebView2, the first launch downloads and installs it. WebView2 is the Windows component that draws the window. Windows 10 and 11 often have it already. The same launch also unpacks `WebView2Loader.dll` next to the executable, or under `%APPDATA%\LocalDrop` when that folder cannot be written. Nothing else has to be installed first: no Python, no extra runtime from this repository.

LocalDrop then asks for the install folder. You can change it, and you can add a desktop shortcut and a Start menu shortcut. After that, opening the installed copy shows the window directly.

To update, open a new `LocalDrop.exe`. It replaces the installed copy and remembers the folder already in use. Settings, keys, and the certificate stay in `%APPDATA%\LocalDrop`.

Windows 10 or 11 is required. The phone must be on the same network as the PC: the Wi-Fi of the same router, or a cable with the phone's personal hotspot turned on. USB alone is not enough, because the browser needs a network address.

## How it works

On launch, choose how to connect.

**Host** opens this computer for a phone. The window shows the HTTPS address, an 8-digit code, and a QR code. Point the phone camera at the QR and the page opens in the browser. Safari on iPhone and Chrome on Android use that same page. There is no phone app to install.

The browser warns that the connection is not private. That warning is expected: the certificate is created on this PC for the local network. Continue to the page. Do not turn HTTPS off.

If the QR was already used, enter the 8-digit code shown on the computer.

When a phone is connected, the bar becomes **Connected**. Click that label to show a new QR for another phone, without disconnecting the first one. The numeric code refreshes at the same time.

**Connect** joins another computer. Type the 8 digits shown on that PC. The link starts on its own at the eighth digit. Files, notes, and activity appear only after the connection succeeds.

Switch language with **EN / IT** at the top. The choice is saved.

## From the phone to the computer

1. On the phone, choose the files and send them.
2. On the PC they show up under **From the phone**. If there is more than one, the first stays visible and the rest open from **More files**.
3. The destination folder is the path row. Click it to pick a folder.
4. **Save selected** writes the files into that folder. **Delete** removes them from the list without copying them.

The saved file is the original, with its date and metadata. There is no second download.

## From the computer to the phone

1. Under **To the phone**, press **Choose files**. A folder can be chosen too: it is sent as one archive and unpacked back into a folder on the PC.
2. **Send** is green only when there is something to send. **Clear** is red only when there is something to remove. With nothing selected they stay gray and cannot be clicked.
3. On the phone, open the page and download the file. For a photo or a video, **Save to Photos** uses the system share sheet and puts the file in the gallery at the original quality.

You can also drag files onto the LocalDrop window.

## Notes and activity

**Notes** is always on. Text written on the PC reaches the phone, and text written on the phone reaches the PC. Waiting texts delete themselves. The minutes are in Settings, from 1 to 240, and the default is 5. The original text you copied on the phone or on the PC is not deleted.

**Activity** is the last panel. It opens and closes, and shows transfers in progress, with pause, cancel, speed, and time left.

## Themes

The theme is chosen at the bottom of Settings. Nebula is the default. The choice is still there after you close the app.

| Nebula | Crimson | Sapphire |
| --- | --- | --- |
| ![Nebula](backgrounds/Nebula-example.png) | ![Crimson](backgrounds/Crimson-example.png) | ![Sapphire](backgrounds/Sapphire-example.png) |

| Purple Rain | Moon | Tiffany |
| --- | --- | --- |
| ![Purple Rain](backgrounds/PurpleRain-example.png) | ![Moon](backgrounds/Moon-example.png) | ![Tiffany](backgrounds/Tiffany-example.png) |

Jungle, the green theme, is included too. Each theme uses its original background image, not a painted gradient.

## What it remembers

* Theme and language
* Download folder
* Device name
* Certificate, keys, and computers already paired, in `%APPDATA%\LocalDrop`

The private key is protected with Windows DPAPI and does not belong in the repository.

## Network

It works when the PC is on Ethernet and the phone is on the Wi-Fi of the same router, on the same subnet.

The page accepts only addresses on the PC's local network. An outside address is refused. The 8-digit code is a second check, on that same network.

| Port | Use |
| --- | --- |
| 47823 | Phone page, HTTPS |
| 47821 | PC-to-PC discovery, UDP |
| 47822 | TLS channel between two PCs |

Windows Firewall must allow inbound LocalDrop, including the Public profile when the network is the phone hotspot.

## Security

The phone page is HTTPS. The certificate is self-signed for this computer's local address, so Safari and Chrome show a warning the first time. The QR code carries a short-lived token and the certificate fingerprint. The token gets the page open through that warning, then it is dropped. After that, the session is a cookie.

Incoming files are stored under random ids, not under the name sent by the phone. The visible name is applied only when you save into the folder you chose.

## From Python to Rust

The Python implementation has been replaced by the Rust application. The repository now builds and publishes the Windows release from `src/` and `embed/`; there is no Python runtime or Python build step.

## From source

Build on Windows with the Rust GNU toolchain and MinGW-w64. Install Rust stable, the `stable-x86_64-pc-windows-gnu` toolchain, and MinGW-w64 with `gcc`, `windres`, `dlltool`, and `libdelayimp.a`.

In PowerShell, point `CC` to the MinGW compiler and add its `bin` folder to `PATH`:

```powershell
$env:CC = (Get-Command gcc).Source
$env:PATH = (Split-Path $env:CC) + ";" + $env:PATH
cargo +stable-x86_64-pc-windows-gnu build --release
```

The executable is `target\release\LocalDrop.exe`. Open it to install LocalDrop, or publish it as the release download. A later copy updates the existing installation.

Tests:

```text
cargo test
```

# iUR Offline — Apple Shortcuts launcher

This shortcut opens the installed iUR web app. It does not transmit the file to a server.

## Create the shortcut
1. Open Shortcuts.
2. Create a new shortcut named `iUR Offline`.
3. Add the `URL` action.
4. Enter the HTTPS address where you published iUR, for example `https://YOUR-SITE.example/`.
5. Add `Open URLs`.
6. Save the shortcut.

## Optional Share Sheet workflow
For file handoff, make a second shortcut:
1. Enable `Show in Share Sheet`.
2. Set accepted input to Files.
3. Add `Open URLs` using the same iUR address.
4. Open iUR and choose the file using its file picker.

iOS does not guarantee that a file passed into a web app can be injected directly into a PWA's file input. The reliable baseline is opening iUR and selecting the file from its own picker. This shortcut is a launcher, not a native executable runtime.

## Offline test
1. Visit the hosted HTTPS site once while online.
2. Add it to the Home Screen from Safari.
3. Open it once and wait for `Offline cache: registered`.
4. Close it, enable Airplane Mode, and launch the Home Screen app.
5. Confirm the interface opens and test with a known compatible WASM module.

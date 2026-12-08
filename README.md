# iUR Offline Edition — v0.2.0

A static, local-first Progressive Web App for iOS Safari and Apple Shortcuts.

## Hosting
Publish this folder to any static HTTPS host. A free static host such as GitHub Pages can serve the app; it does not execute programs on the server. After the first online visit and service-worker cache, the app shell can work offline.

## Install
1. Publish the contents of this folder at an HTTPS origin.
2. Open the site in Safari on iPhone/iPad.
3. Share → Add to Home Screen.
4. Launch iUR once while online and wait for Offline cache status.
5. Test in Airplane Mode.

## Use
Choose a file from the app's file picker. Compatible no-import WASM modules are compiled and invoked in a browser Worker. Other formats receive an inspection/compatibility report.

## Shortcut
Follow `shortcuts/SETUP.md`. The shortcut opens the installed app. It does not send files to a server.

## Current support
- Offline PWA shell and same-origin asset cache.
- Local file picker.
- Basic magic-byte identification for WASM, PE, ELF and Mach-O candidates.
- Restricted browser WebAssembly runtime with no imports and worker timeout.
- EXE/DMG/MSI/ELF/Mach-O compatibility reports.

## Not included
- Full WASI.
- Native EXE or DMG execution.
- Windows/macOS/Linux virtual machines.
- Remote execution.
- Guaranteed execution of arbitrary WASM binaries.

## Important
This is a prototype. iOS may evict PWA cache storage. The first visit requires internet. Keep backups of the project.

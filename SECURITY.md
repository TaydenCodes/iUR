# Security and compatibility notes

- The app makes no file-upload request and has no backend.
- The service worker caches only same-origin static application resources.
- WASM runs in a dedicated browser Worker with no imported host functions.
- A timeout terminates the worker. This does not make arbitrary WASM bug-free or guarantee perfect resource isolation.
- No WASI filesystem, sockets, network imports, JavaScript imports, or host syscalls are provided.
- Do not assume every `.wasm` file has a callable `_start` or `main` export.
- PE, ELF, Mach-O, DMG, MSI and app bundle files are inspected/reported only; they are not launched.
- The file detector uses magic bytes where implemented and may report incomplete or malformed files.
- PWA storage can be evicted by iOS. Keep a copy of the source and test offline after installation.
- The first installation/cache population requires a network connection and a secure HTTPS origin (localhost is a development exception).

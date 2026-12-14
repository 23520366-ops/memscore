# Safety

MemScope is a classroom classifier designed around published feature tables and controlled measurements of clean applications. Live malware can escape isolation, expose host data, or spread through a reachable network. The project uses pre-recorded malware feature rows for detection experiments and clean applications for live measurements. EICAR may be used as an inert file-handling or antivirus test. Never disable or bypass endpoint protection for the demo. [EICAR test file documentation](https://www.eicar.org/download-anti-malware-testfile/)

## Isolate the guests

- Use dedicated guest instances with disposable state and no personal accounts, credentials, or data.
- Keep the Windows guest powered off between runs, with network adapters disconnected and shared folders, shared clipboard, drag and drop, and USB passthrough disabled. Restore the powered-off `sach` snapshot after each measurement. The runner checks the network and shared-folder configuration before and after restoring the snapshot.
- Use one dedicated Android emulator with no signed-in account. Turn on airplane mode and verify Wi-Fi and mobile data are off before measuring. Keep physical Android devices disconnected. Live jobs uninstall the measured app. Restore a clean AVD snapshot when you need to reset the guest after an interrupted run.
- Keep the demo on `127.0.0.1`. The API limits upload size and rejects browser POSTs from other origins. Dataset lookup reads the upload as bytes and computes SHA-256 and MD5.

## Analysing any file

The web page accepts any .apk or .exe (up to 512 MiB). Every file is only executed inside the guest, never on the host: the Android emulator is reset to its `sach` snapshot with Wi-Fi and mobile data turned off, and the Windows guest is restored to its powered-off `sach` snapshot with the network adapters disconnected before and after each run. If you test real malware, do it only on a lab machine with no personal data.

`app/config/allowed_samples.json` is optional: a file listed there gets a display name and launch hints (Android package name, Windows guest filename and arguments).

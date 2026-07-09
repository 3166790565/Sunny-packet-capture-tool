# Change: Initial Project Scan

## Time

- Date: 2026-07-10
- Time: 00:00
- Author: AI assistant

## Reason

This project did not yet contain the required change-log index. Before modifying bug-fix code, an initial scan was created to document current project structure, module responsibilities, and the main capture flow.

## Files Changed

- `docs/change-log/0001-initial-project-scan.md`
  - Lines 1-77: Added the first project scan document.
  - Reason: Establishes baseline documentation for future changes.
- `docs/change-log/INDEX.md`
  - Lines 1-17: Added the change documentation index and referenced this initial scan.
  - Reason: Provides the required entry point for future development documents.

## Project File Index

| Project File or Area | What This Document Explains |
| --- | --- |
| `app.py` | Tkinter UI, certificate state, capture start/stop controls, background event dispatch, export entry points. |
| `capture_engine.py` | SunnyNet capture lifecycle, certificate verification/install helpers, callback binding, HTTP request/response recording. |
| `packet_model.py` | Immutable packet data structures, body rendering metadata, URL host matching. |
| `packet_store.py` | Thread-safe packet merge/order storage used by capture callbacks and UI/export flows. |
| `exporter.py` | Markdown/TXT/multi-file export rendering. |
| `SunnyNet/` | Python wrapper around `SunnyNet64.dll`, including SunnyNet context, HTTP/TCP/UDP/WebSocket event wrappers, cert manager, queue, and compression helpers. |
| `SunnyNet64.dll` | Native SunnyNet runtime used by the Python wrapper. |
| `SunnyNet64.dll.i64` | IDA database artifact for the native DLL. |
| `README.md` | User-facing runtime, certificate, export, and build instructions. |
| `requirements.txt` | Python packaging dependency list. |
| `build.bat` | PyInstaller packaging command for the Windows GUI executable. |
| `.gitignore` | Version-control ignore rules. |

## Behavior Implemented

No runtime behavior was changed by this scan. It only documents the current project layout and required change-log workflow.

Current high-level runtime flow:

```text
UI controls
  -> CaptureEngine.start(process, port, drive_mode)
  -> SunnyNet context + callbacks + OpenDrive
  -> HTTP callbacks
  -> PacketStore merges request/response by theology/message id
  -> UI table + exporter consume PacketStore
```

Current stop flow before bug-fix work:

```text
UI stop
  -> CaptureEngine.stop()
  -> process_cancel_all()
  -> SunnyNet.stop()
```

## Tests and Verification

- Read the project root and meaningful source/config/documentation files.
- No runtime tests were run for this documentation-only baseline.

## Notes and Risks

- The project is Windows/SunnyNet-driver-specific; complete runtime verification may require administrator permissions and a Windows desktop session.
- The first scan intentionally excludes generated/dependency/cache/version-control directories.
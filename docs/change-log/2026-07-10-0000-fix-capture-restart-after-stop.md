# Change: Fix Capture Restart After Stop

## Time

- Date: 2026-07-10
- Time: 00:00
- Author: AI assistant

## Reason

Bug symptoms:

- After starting capture with the SunnyNet driver, stopping capture, and then starting capture again, startup could fail with a driver-loading/startup error.

Cause identified:

- `CaptureEngine.stop()` stopped the SunnyNet service but did not explicitly release the native SunnyNet context.
- The `SunnyNet` wrapper relied on `__del__` to call `ReleaseSunnyNet`, but the wrapper stores C callback objects and Python callbacks, creating object graph references that can delay garbage collection.
- SunnyNet driver mode allows only one middleware service to load the driver. If the old native context is not released immediately after stop, the next `OpenDrive` call can observe the previous context as still active.

## Files Changed

- `SunnyNet/SunnyNet.py`
  - Lines 50-69: Added an explicit, idempotent `release()` method that clears Python callback references, zeroes the native context, and calls `ReleaseSunnyNet` once.
  - Lines 52-56: Changed `__del__` to delegate to `release()` and tolerate late interpreter shutdown or already-released contexts.
  - Lines 292-296: Made `stop()` return immediately when the native context has already been released.
  - Reason: Native resource release must not depend on Python garbage collection when driver ownership affects the next capture session.

- `capture_engine.py`
  - Lines 66-70: Certificate install cleanup now uses the shared SunnyNet disposal path.
  - Lines 102-106: Startup failure cleanup now releases the failed SunnyNet context instead of only stopping the service.
  - Lines 118-122: Certificate fingerprint cleanup now uses the shared SunnyNet disposal path.
  - Lines 176-181: Added `_dispose_app()` as the single stop-and-release cleanup path.
  - Lines 183-194: Normal capture stop now clears process filters, stops the service, and explicitly releases the native context before reporting stopped.
  - Reason: All short-lived and capture-session SunnyNet contexts should follow the same resource lifecycle.

- `docs/change-log/2026-07-10-0000-fix-capture-restart-after-stop.md`
  - Lines 1-79: Added this bug-fix document.
  - Reason: Required project change documentation for the bug fix.

- `docs/change-log/INDEX.md`
  - Lines 12-13: Added this bug-fix document to the development document index.
  - Lines 20-21: Added this bug fix to the chronological change list.
  - Reason: Required index maintenance for the new change document.

## Project File Index

| Project File or Area | What This Document Explains |
| --- | --- |
| `SunnyNet/SunnyNet.py` | Explicit SunnyNet native context release and idempotent stop/release behavior. |
| `capture_engine.py` | Capture stop/start resource lifecycle and shared SunnyNet disposal path. |
| `docs/change-log/` | Documentation added for this bug fix and index maintenance. |

## Behavior Implemented

The capture lifecycle is now:

```text
start capture
  -> create SunnyNet context
  -> start middleware
  -> OpenDrive
  -> bind process filter

stop capture
  -> clear process filters
  -> stop middleware
  -> ReleaseSunnyNet immediately
  -> next start creates a fresh native context and can load the driver again
```

This prevents a stopped capture session from leaving the previous native SunnyNet context alive until garbage collection, which was the likely cause of restart failure.

## Tests and Verification

Commands run:

```bash
python -m py_compile "g:\pythonpoject\sunny\capture_engine.py" "g:\pythonpoject\sunny\SunnyNet\SunnyNet.py"
```

```bash
python -c "from SunnyNet.SunnyNet import SunnyNet; app=SunnyNet(); app.release(); app.release(); app.stop(); print('sunny context release ok')"
```

Verification result:

- Python compile check passed for both modified source files.
- The SunnyNet wrapper can release the native context twice and call `stop()` after release without raising, confirming the cleanup path is idempotent at Python level.

Not run:

- Full GUI driver start/stop/start verification was not run because it requires administrator privileges and an active Windows desktop driver capture session.

## Notes and Risks

- The DLL only exports `OpenDrive` and `UnDrive`; there is no separate non-reboot driver close function in the observed exports. The fix therefore targets the stale SunnyNet context that owns the driver-loading session, not driver uninstallation.
- If restart still fails on a specific machine, the next evidence to collect is the exact `app.error()` text after the second `OpenDrive` failure.
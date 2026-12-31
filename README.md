# Harbor

**Harbor** is an offline-first Windows desktop vault and privacy studio for managing sensitive personal records, tracking document expirations and renewals, and redacting images before sharing.

## Features

- **Encrypted Life Vault**: Organize identity records, warranties, subscriptions, medical summaries, licenses, recovery codes, notes, and encrypted file attachments (PNG, JPEG, BMP, WebP, PDF).
- **Expiry & Renewal Radar**: Monitor upcoming expiration dates, normalized monthly/annual renewal costs, and category spend with one-click cycle advancement.
- **Privacy Redactor**: Permanently overwrite sensitive regions with solid blackout or mosaic blocks, inspect and strip embedded image metadata (EXIF, GPS, XMP, PNG text chunks), apply an optional diagonal watermark, and export a flat PNG.
- **Local Security Controls**: No cloud account, no telemetry, offline-only execution, idle auto-lock, focus-loss privacy blur, screen-capture protection toggle, Windows Clipboard History exclusion with auto-clear, optional Windows Account (DPAPI) quick-unlock, and encrypted backup/restore.

## Build & Run

Requirements: Windows 10/11, .NET 10 SDK, Node.js, and Microsoft Edge WebView2 Runtime.

```powershell
# 1. Build frontend assets
cd src\Harbor.UI
npm install
npm test -- --run
npm run build

# 2. Build and test solution
cd ..\..
dotnet build Harbor.sln -c Release
dotnet test Harbor.sln -c Release

# 3. Launch Harbor
.\Launch-Harbor.ps1
```

## Keyboard Shortcuts

- `Ctrl+K` — Open Command Palette
- `Ctrl+N` — Create new record
- `Ctrl+L` — Lock vault immediately
- `Delete` / `Backspace` — Remove selected redaction region
- `Esc` — Close open drawer, modal, or command palette

## Security

See [SECURITY.md](SECURITY.md) for the security overview and vulnerability reporting process.

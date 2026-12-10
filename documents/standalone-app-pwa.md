# Standalone App (PWA)

**Standalone App:** Progressive Web App (PWA) — installable standalone web app (no separate native app)

## Details
- **System:** DeceptiScan
- **App type:** Web app installed as PWA
- **Display mode:** `standalone` (from `app/templates/pwa/manifest.webmanifest`)
- **Start URL:** Deployed DeceptiScan URL (`/`)
- **Features:** Installable on desktop/mobile, offline cached access (service worker), app manifest icons/shortcuts
- **Note:** Take screenshots from the deployed HTTPS site (PWA install requires a secure context).

## Screenshots

| Label | Screenshot | What to capture |
|---|---|---|
| 1. Install prompt / Install option | ![Install prompt](screenshots/pwa-01-install-prompt.png) | Browser install prompt or the “Install DeceptiScan” option/menu. |
| 2. Installed standalone window | ![Installed standalone window](screenshots/pwa-02-standalone-window.png) | DeceptiScan opened as an installed app (no browser address bar), showing the Home or Scan page. |
| 3. App icon (Home screen/Desktop) | ![App icon](screenshots/pwa-03-app-icon.png) | DeceptiScan app icon after installation on mobile home screen or desktop. |
| 4. Offline mode (optional) | ![Offline mode](screenshots/pwa-04-offline.png) | Offline fallback page (`/offline`) when internet is disconnected. |

## Screenshot folder
Place screenshot files in `documents/screenshots/` using the filenames above.

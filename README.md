# HyperLED for Decky Loader

Zero-copy ambilight screen capture & custom UI wrapper around a stripped-down headless HyperHDR engine for **Decky Loader** on SteamOS / Gamescope (Steam Deck, Steam Machine, and SteamOS-compatible Linux gaming devices).

> **Full Documentation, Screenshots, LED Setup Guide, FAQ & Other Platforms:**
> See the [**HyperLED Master Docs & Hub (`wholee/HyperLED`)**](https://github.com/wholee/HyperLED).
>
> **Bug Reports & Support:**
> Please file all issues on [**HyperLED Issues (`wholee/HyperLED/issues`)**](https://github.com/wholee/HyperLED/issues).

---

## Installation (Decky Loader)

Download a release zip from [**Releases**](https://github.com/wholee/HyperLED-decky/releases) (or the unified [**HyperLED Releases**](https://github.com/wholee/HyperLED/releases)) and install it via **Decky Loader → Settings → Developer → Install Plugin from ZIP**:

- **`HyperLED.zip`** — Standard unprivileged Decky plugin (zero-copy Gaming Mode capture; no root required).
- **`HyperLED-root.zip`** — Adds **silent Desktop Mode capture** (zero-copy DRM/KMS on Wayland & X11 with no screen-sharing prompts) by applying `cap_sys_admin+ep` to `bin/hyperled-bridge` while dropping privileges for both HyperHDR and the capture bridge.

### Updating
HyperLED includes an in-app updater in **Settings → Check for Updates**, or install a newer `.zip` over the existing plugin. Your `settings.json`, saved profiles, and LED hardware configuration are preserved automatically.

---

## Development & Building

```bash
# Typecheck frontend + run Python unit tests
pnpm run test

# Fetch locked prebuilt binaries (HyperHDR-headless + hyperled-bridge) into bin/
./scripts/fetch_artifacts.py

# Build release zip via Decky CLI
./.vscode/build.sh
```

### Upstream Dependencies (`artifacts.lock.json`)
- [**`wholee/HyperLED-core`**](https://github.com/wholee/HyperLED-core) — Shared Python controller (`RuntimeHost`, headless HyperHDR RPC, LED layout, Local Web UI) & `@hyperled/ui` React components.
- [**`wholee/HyperLED-bridge`**](https://github.com/wholee/HyperLED-bridge) — Native C PipeWire/EGL, DRM/KMS, X11, and Wayland portal frame-grabber.
- [**`wholee/HyperLED-hyperhdr`**](https://github.com/wholee/HyperLED-hyperhdr) — Reproducible, stripped-down 100% headless Debian 12 LED engine derived from upstream HyperHDR `v22.0.0.0` (WebUI, grabbers, MQTT, CEC, Protobuf, SSDP, and systray removed).

## License
MIT License — see [LICENSE](LICENSE) and [LICENSE-HyperHDR](LICENSE-HyperHDR).

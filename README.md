# qPwnagotchi — Pwnagotchi Manager

A small PyQt6 desktop app to manage **your own** Pwnagotchi over SSH.

![Screenshot](screenshot.png)

This project intentionally does **not** provide features for offensive actions.
It is a remote-admin convenience tool for a device you already own.

## Features

- **Dashboard** — native cards: name/face, mode, epoch/reward, handshakes, peers, uptime, CPU temp, load, memory, disk, IP, battery (REST API + SSH probe).
- **Service control**, **Details** (raw `uname`/`df`/`ip`), **Logs** and a **Live log** viewer (follow, level filter, search, pause).
- **Config editor** — TOML syntax check, diff before save, automatic on-device backup, backups browser with one-click restore.
- **Plugins** — searchable catalog (version, status, update badges, filters); toggle `enabled` (comment/format preserving); install / update / upgrade via the on-device CLI.
- **History** — charts of temperature, battery, memory, load, handshakes and epoch per device (SQLite, 30 days), availability %, CSV export.
- **Themes** — light, dark or follow-system (View → Theme).
- **Handshakes** — list, download, delete captures (no cracking or attack features).
- **Files** — SFTP manager with drag & drop, overwrite prompt, cancellable transfers.
- **Terminal** — real PTY shell (colours, `top`/`nano`, resize, selection/copy/paste, Ctrl/Tab/arrow keys row) + a quick one-command box. No scrollback view or bracketed paste yet.
- **Fleet** — poll many devices (failing ones are polled less often), bulk restart/run/reboot/shutdown, CSV export, *Trust host key…*. Desktop notifications (offline/online, new handshakes, service stopped, low battery) use the system tray and can be switched off under View → Desktop notifications.
- **LCD** preview of the on-device web UI (per-profile zoom/reload, self-signed cert trust).
- **Profiles** — saved connections, keyring password storage, connect-on-launch, `--profile NAME --connect`.
- **Security** — SSH host-key verification (trust on first use, refused loudly when it changes).
- **Discovery** of devices (mDNS + USB/Bluetooth-tether addresses), **mode switch** AUTO/MANUAL, reboot/shutdown.

## Architecture

qPwnagotchi is a single-process PyQt6 app. `MainWindow` (`ui_main.py`) owns one
shared `SSHClient` (paramiko; commands + one lazily-created SFTP channel) that
the tabs use through `run_in_thread` (a `QThread` + `Worker`, result delivered
back on the GUI thread). A `Session` object owns that client, watches the link and
reconnects with back-off. The **Fleet** tab is independent of that session: each
probe/bulk action uses its *own* short-lived `SSHClient` on a `QThreadPool`.
The Dashboard reuses the same probe (`fleet.collect_status`) on the shared session.

```
app.py                       entry point (--version works headless)
pwnman/pwnman/
  version.py                 single source of truth for the version
  ui_main.py                 main window: menus, connection bar, profiles, session wiring
  details_tab / services_tab / logs_tab / config_tab / plugins_tab / power_tab / lcd_tab / dialogs   one module per tab
  metrics_store.py / metrics_tab.py / chart.py   history database, tab, QPainter line chart
  plugin_catalog.py          Qt-free plugin merge/filter logic
  theme.py                   light/dark/system palettes
  ssh_client.py              paramiko wrapper (exec, SFTP, key/passphrase handling)
  remote_config.py           safe read/write of root-owned files (SFTP + sudo cp + backup)
  plugins_toml.py            Qt-free config.toml plugin parsing/toggling
  session.py                 connection state, watchdog, auto-reconnect
  known_hosts.py             TOFU host-key store/policy
  secrets_store.py           OS keyring backend for passwords
  remote_cmds.py             every remote shell command (quoted + validated)
  config_tools.py            TOML check, diff, config backups
  pty_terminal.py            PTY terminal (pyte emulator + Qt view)
  ssh_terminal.py            "Quick cmd" one-command box (cwd carried across commands)
  dashboard_tab.py / handshakes_tab.py / live_log_tab.py   dashboard, capture manager, log streaming
  logs_model.py              Qt-free log level/search filtering
  alerts.py                  notification rules over successive status samples
  discovery.py / discovery_dialog.py   mDNS + well-known address scan, "Discover devices…"
  settings.py                QSettings wrapper (window, last tab, LCD prefs, theme)
  nav_tabs.py                left navigation rail
  fleet.py / fleet_tab.py    multi-device polling (SSH probe + REST, tries `/api/session` then `/api/v1/session`)
  file_manager.py            SFTP browser (drag & drop, recursive transfer/delete)
  export_folder_tab.py       tar.gz a remote folder via sudo
  profile_store.py / profile_dialog.py / models.py   saved profiles (JSON, 0600; passwords in the OS keyring when available)
  resources.py / async_utils.py
tests/                       unit tests (no network) + tests/e2e (needs the fake device)
docker/                      hermetic build + e2e images
packaging/                   .desktop, icons, rpm spec, NSIS installer
scripts/                     build / package / e2e scripts
```

## Running from source

```bash
make venv     # create .venv and install requirements
make run      # launches the GUI
make test     # unit tests (offscreen Qt, no network)
```

Requirements (pinned in `requirements.txt`): PyQt6, PyQt6-WebEngine, paramiko,
tomlkit (+ tomli on Python 3.10), pyte (terminal emulation), keyring (password
storage), zeroconf (mDNS discovery); PyInstaller for packaging. Developed and
tested on Python 3.12; the CI matrix also lists 3.10 and 3.13.

### Command line

```bash
python app.py                                  # start the GUI
python app.py --profile "my-gotchi" --connect  # select a saved profile and connect
python app.py --version                        # print the version (works headless)
```

A profile with *Connect on launch* ticked connects automatically at startup.

### Where data is kept

| What | Where |
| ---- | ----- |
| Profiles (`profiles.json`, 0600), `known_hosts`, `metrics.db` | per-user config dir: `~/.config/qPwnagotchi` (Linux, honours `XDG_CONFIG_HOME`), `%APPDATA%\qPwnagotchi` (Windows), `~/Library/Application Support/qPwnagotchi` (macOS) |
| Passwords | OS keyring when a backend exists, otherwise inside `profiles.json` |
| Window size, last tab, LCD zoom/reload, theme, notification switch, trusted LCD certificates | Qt `QSettings` (platform default location) |

Metrics history keeps 30 days and records at most one sample per device every 20 s.

## Building (everything hermetic, in Docker)

Only Docker (with buildx) is needed; toolchains, Wine and NSIS live in the
images. Artifacts land in `dist/`.

| Command            | Output                                                                 |
| ------------------ | ---------------------------------------------------------------------- |
| `make linux-amd64` | `qpwnagotchi-<v>-amd64`, `qpwnagotchi_<v>_amd64.deb`, `qpwnagotchi-<v>-1.x86_64.rpm` |
| `make linux-arm64` | same for arm64 / aarch64 via qemu emulation (**experimental**, see below) |
| `make windows`     | `qpwnagotchi-<v>-windows-x64-setup.exe` (NSIS) + portable `.zip` (Wine) |
| `make dist-all`    | all of the above + `SHA256SUMS` (`make checksums` alone regenerates it)  |

**arm64 note (experimental):** PyQt6's aarch64 wheels are `manylinux_2_39`, so `make linux-arm64` builds on Debian trixie and the result needs glibc ≥ 2.39 (e.g. Debian 13, Ubuntu 24.04). This target has not completed a build or been run on arm64 hardware yet. On older systems run from source against the distro's `python3-pyqt6`.

arm64 on an x86 host needs qemu/binfmt registered once:
`docker run --privileged --rm tonistiigi/binfmt --install arm64`.

Host builds (no Docker) remain available: `make build`, `make deb`, `make rpm`.
PyInstaller cannot cross-compile, hence the per-platform containers. The
version comes from `pwnman/pwnman/version.py` (a `vX.Y.Z` git tag wins; untagged
builds get `+git<sha>`); override with `make VERSION=1.2.3 ...`.

Install: `sudo dpkg -i dist/qpwnagotchi_*.deb` / `sudo rpm -i dist/*.rpm` /
run the Windows setup (or unzip the portable build). armhf and riscv64 have no
PyQt6 wheels: run from source against distro `python3-pyqt6`.

The Windows installer is built under Wine; it has not been executed on a real
Windows machine yet. Packages are unsigned.

## Testing

```bash
make test           # unit tests, offscreen Qt, no network
make e2e            # hermetic end-to-end suite: unit + e2e tests (needs Docker)
make e2e-package    # (re)build the amd64 .deb, install it in a clean container, boot the GUI
make lint           # ruff
```

Pass pytest arguments to the e2e run through `PYTEST_ARGS`, e.g.
`PYTEST_ARGS="-v -k history tests" make e2e` (default: `-v tests`).

`make e2e` builds a *fake Pwnagotchi* image (sshd, sudo, stub `systemctl` /
`reboot` / `pwnagotchi plugins` / `vcgencmd` / `nc`, a root-owned `config.toml`,
plugin directories, handshakes, a live log writer and a REST API) and a runner
image that drives the **real GUI** (offscreen Qt) over real SSH/SFTP. They talk
over a Docker `--internal` network: no internet, no published ports. The device
is reset to a pristine state before every test, and each test gets its own
config directory. Tests marked `untrusted` start without the device's host key
trusted so the first-connect prompt can be exercised.

It covers connect/auth (password, key, encrypted key), host-key trust and
change, reconnect, services, logs and live log, dashboard, history, plugin
catalog and toggling, config check/diff/save/backups, SFTP transfer (conflicts,
cancel), export, handshakes, both terminals, profiles, fleet, discovery,
alerts, mode switch, power and theme.

`.github/workflows/ci.yml` runs lint, unit tests (Python 3.10/3.12/3.13), the e2e
suite and, on tags, the release build. It has not been run on GitHub yet.

## Security notes

- Passwords live in the OS keyring when a backend is available; otherwise they are stored in plain JSON (`0600`) in `profiles.json` (the app does not warn about this yet).
- SSH host keys are verified against `known_hosts` in the config dir: unknown keys need confirmation, changed keys are refused (explicit *Replace key* only). Fleet probes never prompt; use *Trust host key…*.
- The form defaults (`raspberry` / `changeme`) are the stock Pwnagotchi credentials; change them on the device.
- The Web LCD trusts self-signed certificates only per host + SHA-256 fingerprint, after confirmation.

## Known limitations

- Written against stock Pwnagotchi behaviour; image variants differ. Not verified on a real device: the plugin CLI table format, AUTO/MANUAL mode marker files (`/root/.pwnagotchi-auto|manual`), the web API field names, and PiSugar/UPS battery readings. Each is parsed defensively and degrades to blank values.
- The remote commands use passwordless `sudo` (`sudo -n`); without it, handshakes, config and some services fail with an error.
- Windows, macOS and arm64 builds are untested at runtime.

## Cleaning up

```bash
make clean      # removes build/, dist/, __pycache__, .pytest_cache
make distclean  # also removes .venv
```

## License

No license file has been added yet, so all rights are reserved by default.

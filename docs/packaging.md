# Packaging: the standalone Windows exe

Produces `dist/iot-scanner.exe`: one file that needs no Python. Started without
arguments it opens the dashboard; with arguments it is the command-line tool.

It contains the scanner, Flask, the `api` package, and the templates and static
files of the dashboard. `src/launcher.py` starts the dashboard. Results and
settings are kept in `%LOCALAPPDATA%\IoTScanner` (`src/app_paths.py`).

## Build

```bash
# One-time: build tooling is separate from the runtime requirements.txt
venv/Scripts/pip.exe install -r requirements-build.txt

# Build (from the repo root)
venv/Scripts/pyinstaller.exe --clean --noconfirm iot-scanner.spec
```

Output: `dist/iot-scanner.exe`. `--clean` clears PyInstaller's cache and
`build/` directory first, so a stale hidden-import list from a previous run
can't leak into a new build.

### Or let GitHub Actions build it

`.github/workflows/build-exe.yml` builds the same exe on a Windows runner
for every push to `v1.0-prep` and every pull request into it or `main`,
checks it (see section 4 of `docs/smoke-test.md`), and uploads
`iot-scanner.exe` with its `.sha256` as a downloadable artifact on the run.
The runner has Python installed, so this is not the clean-machine test (#5).

## Verifying a build before shipping it

```bash
# Targeted scan + full vuln pipeline against localhost
dist/iot-scanner.exe -t 127.0.0.1 -p --vuln-check --dry-run -o result.json
```

Check for: exit code 0, `result.json` contains a `vulnerability_report` key
(proves the vulnerability checker runs in the frozen exe, not just that the
exe launched — but not that the paramiko/cryptography/bcrypt bundle works:
a dry run never imports paramiko, `--self-test` does), and no `nmap`/`Npcap` reference anywhere in the output.

`build/iot-scanner/warn-iot-scanner.txt` (written by every build) is worth
checking after changing the spec: it lists the modules PyInstaller could not find.

`python .github/ci/check_dashboard_exe.py dist/iot-scanner.exe` starts the exe
without arguments on demo data and checks its pages. It never starts a scan.
GitHub Actions runs it on every build.

This is a fast local proxy, not the full smoke test — see the Cycle 2
tracking issue (#5) for the Windows-Sandbox / Python-removed-from-PATH
verification that this actually works on a machine with no Python
installed at all.

## Why paramiko/cryptography/bcrypt/nacl are included

`--vuln-check` needs `scanner.vulnerability_checker`, which needs
`paramiko` (and transitively `cryptography`, `bcrypt`, `PyNaCl`). These
are declared as explicit `hiddenimports` in the spec, because
`scanner/__init__.py` resolves
`VulnerabilityChecker` lazily (#3), so nothing forces analysis to walk
that import chain unless it's named directly.

## Requirements

- `requirements-build.txt` pins PyInstaller (6.21.0, the first version with
  Python 3.14 wheels at time of writing) — build-only, not part of the
  shipped app and not merged into `requirements.txt`.
- Build machine: Windows, with the project's `venv/` set up per the main
  README's install steps.

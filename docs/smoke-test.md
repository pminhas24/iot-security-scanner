# Smoke test: does the exe actually run a scan with no Python installed? (#5)

This file is the technical reference for the two smoke-test scripts. For the
step-by-step checklist a person follows before a release, see
[`SMOKE_TEST.md`](SMOKE_TEST.md).

The pass/fail signal is always the scan output -- a device found, a populated
`vulnerability_report`, valid JSON on disk -- never "PyInstaller exited 0" or
"the exe launched." Re-run this for every new exe build.

## 1. Fast local proxy (PATH-scrubbed run)

```powershell
powershell -File scripts\smoke_test_no_python.ps1
```

Strips every PATH entry that resolves `python.exe`/`python3.exe`/`py.exe`,
unsets `PYTHONHOME`/`PYTHONPATH`, then runs the built exe against 127.0.0.1
with `-p --vuln-check --dry-run` and checks: exit code 0, JSON written, and
a populated `vulnerability_report` key in it (proves the vulnerability
checker runs in the frozen exe, not just that the binary starts).

A dry run never imports paramiko (#19), so both scripts first run
`iot-scanner.exe --self-test` (#22). It loads and uses paramiko, cryptography,
bcrypt and PyNaCl, opens no connection, and exits 1 if one of them fails. The
manual step 4.4 in `SMOKE_TEST.md` is still required: only that one logs in to
a real device.

This is fast (seconds) and catches anything that shells out to `python`/`py`
or otherwise reaches outside the frozen bundle. It does **not** prove the
exe carries every runtime dependency a truly clean OS would be missing
(fresh VC++ redistributables, etc.) -- only a real clean-OS run does that.

## 2. Windows Sandbox (the true criterion)

Requires the Windows Sandbox optional feature enabled and a GUI/interactive
session -- generate the config, then run it by hand:

```powershell
powershell -File scripts\prepare_sandbox_smoke_test.ps1
```

This writes `dist\sandbox_run.bat` (the logon script Sandbox will execute
on a clean image) and `scripts\sandbox-smoke-test.generated.wsb` (the
Sandbox config, with this machine's real paths filled in -- it's
machine-specific and gitignored, regenerate it after every clone/move).

Then:

1. Double-click `scripts\sandbox-smoke-test.generated.wsb`.
2. Wait for the sandbox desktop to appear and the logon command to finish
   (a few seconds) -- it runs `where python` first and fails loudly if
   Python is somehow resolvable inside the sandbox, then runs the exe.
3. On the **host**, check `dist\sandbox-out\RESULT.txt` -- the last line
   must read `PASS`. `scan-result.json` in the same folder is the exe's
   actual output for manual inspection.
4. Close the sandbox window. Sandbox state never persists between runs,
   so there is nothing to clean up.

### If Windows Sandbox isn't enabled on the build machine

`Containers-DisposableClientVM` is the optional feature name (Settings ->
Optional Features -> More Windows Features -> "Windows Sandbox", or
`Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM`
from an elevated prompt) -- enabling it requires admin rights and a reboot.
Until it's enabled, step 1's fast proxy is the only automated check
available; treat #5 as unverified for its primary acceptance criterion
until an actual Sandbox run has produced a `PASS` in `RESULT.txt`.

## 3. CVE lookup helper (`scripts\cve_smoke_banner.ps1`)

The first two legs are dry runs, so neither touches the CVE lookup. This
helper covers it without needing a real out-of-date device: it listens on
127.0.0.1 only and answers every connection with `Server: Apache/2.4.49`.
The scanner fingerprints that as Apache 2.4.49, queries the live NVD API
over HTTPS, and should report several `cve_match` findings worded "may be
affected (based on version)". Apache 2.4.49 is used because NVD lists many
CVEs for it, including CRITICAL ones, so the device should rate HIGH.

```powershell
# window 1
powershell -ExecutionPolicy Bypass -File scripts\cve_smoke_banner.ps1
# window 2
dist\iot-scanner.exe -t 127.0.0.1 -p --ports 8022 --vuln-check
```

Port 8022 is not a credential-test port, so no logins are attempted. This
is the only check of the frozen exe's certificate-verified HTTPS, and it is
run by hand; it needs internet access. See step 4.5 of `SMOKE_TEST.md` for the
expected output and how to read a "lookup unavailable" result.

## 4. GitHub Actions build (`.github/workflows/build-exe.yml`)

Every push to `v1.0-prep` or `overnight` (and every pull request into `v1.0-prep`
or `main`) builds
the exe on a `windows-latest` runner with `scripts\release.ps1`, then checks
the frozen build:

1. The CVE lookup modules, `requests`, `paramiko`, `cryptography`, `bcrypt`
   and `nacl` are in the bundle (read from PyInstaller's `PYZ-00.toc`).
2. `iot-scanner.exe --help` exits 0.
3. `scripts\smoke_test_no_python.ps1` passes (section 1).
4. Started without options, the exe serves the dashboard on demo data, and a
   second start finds the first (`.github/ci/check_dashboard_exe.py`). No scan runs.
5. A scan of a mock SSH banner (`OpenSSH 8.9p1`) on 127.0.0.1 identifies the
   service and reports CVEs from a local mock NVD. The workflow points
   `services.nvd.nist.gov` at 127.0.0.1 in the runner's hosts file, so the
   live NVD API is never called; the mock answers with the hand-written
   fixture `.github/ci/nvd_openssh_8.9p1.json` (two made-up CRITICAL CVEs),
   and the device must be rated high or critical.

If every check passes, `iot-scanner.exe` and `iot-scanner.exe.sha256` are
uploaded as the run's `iot-scanner-v<version>-windows-exe` artifact (version
from `pyproject.toml`; kept 90
days; downloading it needs a GitHub sign-in).

This does **not** replace section 2 or `SMOKE_TEST.md`: the runner has
Python installed, and the CVE check uses a mock NVD, not the real one.
Issue #5 stays open until a clean-machine run passes.

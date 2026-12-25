"""
How scan results are worded and ordered on the dashboard.

Pure functions over the dicts DatabaseManager returns. Nothing here changes
a finding, a score or an API response: it only decides what the HTML pages
call things and what they show first.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, Sequence

from flask import Flask

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

FINDING_LABELS = {
    "default_credentials": "Default password accepted",
    "insecure_protocol": "Unencrypted remote login",
    "dangerous_port": "Risky service open to the network",
    # CVE findings are version comparisons, not proof: say so in words.
    "cve_match": "Possible known vulnerability",
    "cve_possible": "Possible known vulnerability (lower confidence)",
    "cve_truncated": "More CVEs not shown",
    "cve_lookup_unavailable": "CVE check incomplete",
    "check_failed": "Check failed",
    "default_credentials_check": "Password test not run",
    "default_credentials_inconclusive": "Password test inconclusive",
}

# Findings that record a check which did not happen, not a problem.
NOT_CHECKED = ("cve_lookup_unavailable", "check_failed",
               "default_credentials_check",
               "default_credentials_inconclusive")

PASSWORD_GAPS = ("check_failed", "default_credentials_check",
                 "default_credentials_inconclusive")

# Findings that share a cause, and so a fix, when they name the same port.
FIX_GROUPS = {
    "insecure_protocol": "service",
    "dangerous_port": "service",
    "cve_match": "cve",
    "cve_possible": "cve",
    "cve_truncated": "cve",
}

SERVICE_LABELS = {
    "ftp": "FTP",
    "ssh": "SSH",
    "telnet": "Telnet",
    "smtp": "Mail (SMTP)",
    "domain": "DNS",
    "http": "Web (HTTP)",
    "http-alt": "Web (HTTP)",
    "https": "Web (HTTPS)",
    "https-alt": "Web (HTTPS)",
    "pop3": "Mail (POP3)",
    "imap": "Mail (IMAP)",
    "microsoft-ds": "Windows file sharing",
    "rtsp": "Video stream (RTSP)",
    "mqtt": "MQTT",
    "secure-mqtt": "MQTT (encrypted)",
    "coap": "CoAP",
    "upnp": "UPnP",
    # What the static port table calls port 9000.
    "cslistener": "Device management",
}

# Why a port is rated as it is, when the reason is not the open port itself.
PORT_RISK_REASONS = {
    "default_credentials": "default password",
    "cve_match": "possible CVEs",
    "cve_possible": "possible CVEs",
}

# The checker's note on how a port's rating was adjusted for the device type.
_EXPECTED_NOTE = re.compile(
    r" ?\((common|unexpected) for (\w+) devices(?:, downgraded from \w+)?\)")

SCAN_TYPE_LABELS = {
    "full": "Full scan",
    "quick": "Quick scan",
    "discovery": "Device search",
    "targeted": "Single-device scan",
}


# ---------------------------------------------------------------------------
# Words
# ---------------------------------------------------------------------------

def humanize(name: Optional[str]) -> str:
    """Turn a code name into words: "smart_appliance" -> "Smart appliance"."""
    words = (name or "unknown").replace("_", " ").strip()
    return words[:1].upper() + words[1:]


def finding_label(kind: Optional[str]) -> str:
    """Readable name for a vuln_type."""
    return FINDING_LABELS.get(kind or "", humanize(kind))


def service_label(service: Optional[str]) -> str:
    """Readable name for a service from the port table."""
    return SERVICE_LABELS.get(service or "", humanize(service))


def scan_type_label(scan_type: Optional[str]) -> str:
    """Readable name for a scan type."""
    return SCAN_TYPE_LABELS.get(scan_type or "", humanize(scan_type))


def plain_details(text: Optional[str]) -> str:
    """
    Finding text without internal names.

    Rating notes such as "(common for camera devices, downgraded from high)"
    become "Usually expected on a camera." Other underscores are left alone:
    CVE descriptions name real modules such as ngx_http_mp4_module.
    """
    text = (text or "").replace("[DRY RUN] ", "")
    note = _expected_note(text)
    if not note:
        return text
    return f"{_EXPECTED_NOTE.sub('', text).rstrip('. ')}. {note}"


def _expected_note(text: str) -> str:
    """Whether the port is normal for the device, as a sentence, or ""."""
    match = _EXPECTED_NOTE.search(text)
    if not match:
        return ""
    kind = match.group(2).replace("_", " ")
    if kind == "network storage":
        kind += " device"
    usually = ("Usually" if match.group(1) == "common" else "Not usually")
    return f"{usually} expected on a {kind}."


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def duration_text(seconds: Optional[float]) -> str:
    """A scan's duration in words, or "" if it was not recorded."""
    if not seconds:
        return ""
    if seconds < 90:
        return _plural(max(1, round(seconds)), "second")
    return _plural(round(seconds / 60), "minute")


def _parse_utc(timestamp: object) -> Optional[datetime]:
    """Read a database timestamp (UTC, no offset); None if unreadable."""
    try:
        return datetime.fromisoformat(str(timestamp)).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def iso_time(timestamp: object) -> str:
    """Timestamp for <time datetime>, or ""."""
    parsed = _parse_utc(timestamp)
    return parsed.isoformat() if parsed else ""


def readable_time(timestamp: object) -> str:
    """Timestamp as "21 Dec 2026, 14:02 UTC"; unreadable input unchanged."""
    parsed = _parse_utc(timestamp)
    if parsed is None:
        return str(timestamp or "")
    return f"{parsed.day} {parsed:%b %Y, %H:%M} UTC"


# ---------------------------------------------------------------------------
# What to do, in what order
# ---------------------------------------------------------------------------

@dataclass
class Fix:
    """One thing the owner can do, and why."""
    title: str
    severity: str
    port: Optional[int]
    action: str = ""
    why: str = ""
    # The individual CVEs, for a step about outdated software.
    cves: list[dict] = field(default_factory=list)


def _kind(vuln: dict) -> str:
    return vuln.get("vuln_type") or vuln.get("type") or ""


def _severity(item: dict) -> str:
    return str(item.get("severity") or "info").lower()


def _rank(severity: str) -> int:
    """Position in SEVERITY_ORDER; unknown severities sort last."""
    if severity in SEVERITY_ORDER:
        return SEVERITY_ORDER.index(severity)
    return len(SEVERITY_ORDER)


def _kind_rank(kind: str) -> int:
    """Confirmed, directly fixable problems before version comparisons."""
    kinds = list(FINDING_LABELS)
    return kinds.index(kind) if kind in kinds else len(kinds)


def _describe(vuln: dict) -> dict:
    return {
        "label": finding_label(_kind(vuln)),
        "severity": _severity(vuln),
        "details": plain_details(vuln.get("details") or vuln.get("description")),
        "port": vuln.get("port"),
    }


def _fix_title(kind: str, port: dict) -> str:
    if FIX_GROUPS.get(kind) == "cve":
        software = f"{port.get('product') or ''} {port.get('version') or ''}".strip()
        return (f"Check for updates to {software}" if software
                else finding_label(kind))
    service = port.get("service")
    if kind == "dangerous_port" and service and service != "unknown":
        return f"{service_label(service)} is open to the network"
    return finding_label(kind)


def fixes(device: dict) -> list[Fix]:
    """
    The device's findings as things to do, most urgent first.

    Findings with the same cause on the same port are one step: Telnet is
    reported both as a protocol and as an open port, and one outdated
    program can match many CVEs. A step has one action and one explanation,
    taken from its most specific finding.
    """
    ports = {p.get("port"): p for p in device.get("ports") or []}
    vulns = sorted(
        (v for v in device.get("vulnerabilities") or []
         if _kind(v) not in NOT_CHECKED),
        key=lambda v: (_rank(_severity(v)), _kind_rank(_kind(v))),
    )
    grouped: dict[tuple, list[dict]] = {}
    for index, vuln in enumerate(vulns):
        group = FIX_GROUPS.get(_kind(vuln))
        # Anything without a group stands alone, hence the index.
        key = (group, vuln.get("port")) if group else (group, index)
        grouped.setdefault(key, []).append(vuln)

    result = []
    for (group, _), members in grouped.items():
        # Worded by its most specific cause; as urgent as its worst finding.
        lead = min(members, key=lambda v: _kind_rank(_kind(v)))
        fix = Fix(
            title=_fix_title(_kind(lead), ports.get(lead.get("port"), {})),
            severity=_severity(members[0]),
            port=lead.get("port"),
            action=lead.get("remediation") or "",
        )
        if group == "cve":
            fix.cves = [_describe(v) for v in members]
            shown = sum(_kind(v) != "cve_truncated" for v in members)
            more = "more than " if shown < len(members) else ""
            fix.why = (f"This version may be affected by {more}"
                       f"{_plural(shown, 'known CVE')}.")
            if shown > 1:
                fix.action = (
                    "Check whether this device's software has been updated past "
                    "the versions listed in the CVEs below, and update it if not."
                )
        else:
            fix.why = _describe(lead)["details"]
            # Only the open-port finding knows if the port is normal here.
            notes = (_expected_note(v.get("details") or "") for v in members)
            note = next(filter(None, notes), "")
            if note and note not in fix.why:
                fix.why = f"{fix.why} {note}"
        result.append(fix)
    return result


def not_checked(device: dict) -> list[dict]:
    """Checks that did not run on this device, or only partly."""
    vulns = device.get("vulnerabilities") or []
    gaps = [_describe(v) for v in vulns if _kind(v) in NOT_CHECKED]
    # The two status lines cover what has no finding of its own.
    password = device.get("password_check") or ""
    listed = {v.get("port") for v in vulns if _kind(v) in PASSWORD_GAPS}
    # A finding already explains its port, so skip a line with nothing else.
    ports = {int(p) for p in re.findall(r" port (\d+): (?:NOT|\d+ of|a default)", password)}
    if "skipped" in password or "not run" in password:
        if not listed:
            gaps.append(_status_line(password))
    elif ports - listed:
        gaps.append(_status_line(password))
    cve = device.get("cve_check") or ""
    if any(sign in cve for sign in ("skipped", "not run", "NOT checked", "not finished")):
        gaps.append(_status_line(cve))
    return gaps


def _status_line(line: str) -> dict:
    label, _, details = line.partition(": ")
    return {"label": label, "severity": "info", "details": details, "port": None}


def port_risk(device: dict, port: dict) -> tuple[str, str]:
    """
    The (rating, reason) to show for a port: its worst finding if it has one.

    The port table rates RTSP high everywhere, while the finding takes
    the device type into account. Showing both would contradict itself. The
    reason is "" when it is simply that the port is open.
    """
    found = [v for v in device.get("vulnerabilities") or []
             if v.get("port") == port.get("port") and _severity(v) != "info"]
    if not found:
        return _severity(port), ""
    worst = min(found, key=lambda v: (_rank(_severity(v)), _kind_rank(_kind(v))))
    return _severity(worst), PORT_RISK_REASONS.get(_kind(worst), "")


# ---------------------------------------------------------------------------
# The report at the top of the dashboard
# ---------------------------------------------------------------------------

def report(
    devices: list[dict],
    scan_history: list[dict],
    shown_scan: Optional[dict] = None,
    newer_scan: Optional[dict] = None,
    also_urgent: Sequence[dict] = (),
) -> dict:
    """
    The opening summary.

    Args:
        devices: The devices of shown_scan.
        scan_history: The latest scans.
        shown_scan: The latest scan that finished. It can be older than
            everything in scan_history.
        newer_scan: A running scan, or a later one that failed or was stopped.
        also_urgent: Devices at critical or high risk according to another
            scan, which was stopped early.

    Returns a dict with:
        state: "results", or why there are none: "none" (never scanned),
            "running", "failed" or "empty" (finished, nothing found).
        scan: the scan the state is about, or None.
        newer: a later scan that is running, failed or stopped, or None.
        headline: the opening sentences, for the "results" state.
        notes: further sentences for that state.
    """
    latest = max(scan_history, key=lambda s: s["scan_id"], default=None)
    scan = shown_scan or newer_scan or latest
    newer = (newer_scan if shown_scan and newer_scan
             and newer_scan["scan_id"] != shown_scan["scan_id"] else None)
    stopped = bool(scan) and scan.get("status") == "incomplete"
    if not devices:
        state = "none"
        if scan:
            state = {"running": "running", "failed": "failed"}.get(
                scan.get("status") or "", "empty")
        return {"state": state, "scan": scan, "newer": newer,
                "headline": [], "notes": []}

    levels = [str(d.get("risk_level") or "not_assessed").lower() for d in devices]
    unknown = levels.count("not_assessed")
    urgent = sum(level in ("critical", "high") for level in levels)
    medium = levels.count("medium")
    scan_type = scan.get("scan_type") if scan else None
    notes = []

    if scan_type == "discovery":
        subject = "It has" if len(devices) == 1 else "They have"
        verdict = f"{subject} not been checked for problems."
        notes.append("This scan only looked for devices. Run a quick or full "
                     "scan to check them.")
    elif urgent:
        verdict = f"{urgent} {'needs' if urgent == 1 else 'need'} attention now."
    elif also_urgent:
        verdict = (f"Another scan, stopped early, found "
                   f"{_plural(len(also_urgent), 'device')} that "
                   f"{'needs' if len(also_urgent) == 1 else 'need'} attention now.")
    elif unknown == len(devices):
        verdict = "None could be assessed."
    elif unknown:
        verdict = "Nothing urgent was found on the devices that were assessed."
    elif stopped:
        verdict = "Nothing urgent was found before the scan was stopped."
    else:
        verdict = "Nothing needs urgent attention."

    if stopped:
        notes.append("This scan was stopped before it finished, so there may be "
                     "more devices and problems than listed here.")

    if unknown and scan_type != "discovery":
        notes.append(f"{_plural(unknown, 'device')} "
                     f"{'was' if unknown == 1 else 'were'} not assessed, so "
                     f"this scan cannot say whether "
                     f"{'it is' if unknown == 1 else 'they are'} safe.")

    if medium:
        notes.append(
            f"{medium} {'more ' if urgent else ''}"
            f"{'is' if medium == 1 else 'are'} rated medium: worth fixing "
            f"when you have time."
        )

    def says(name: str, text: str) -> bool:
        return any(text in (d.get(name) or "") for d in devices)

    if says("password_check", "dry run") or says("cve_check", "dry run") or any(
            _kind(v) == "default_credentials_check"
            for d in devices for v in d.get("vulnerabilities") or []):
        notes.append("This was a dry run, so passwords were not tested and known "
                     "CVEs were not looked up.")
    else:
        # A quick scan from the command line does test passwords.
        if says("password_check", "not part of this scan") or (
                scan_type == "quick" and not says("password_check", ": ")):
            notes.append("This was a quick scan, so passwords were not tested.")
        elif says("password_check", "turned off in Settings"):
            notes.append("Trying default passwords was turned off in Settings, "
                         "so passwords were not tested.")
        if says("cve_check", "turned off in Settings"):
            notes.append("The known-CVE check was turned off in Settings, so "
                         "known CVEs were not looked up.")
        if says("cve_check", "--no-cve-lookup"):
            notes.append("This scan was run with --no-cve-lookup, so known CVEs "
                         "were not looked up.")
    # Besides what was left out on purpose, and is named above.
    partial = sum(
        any(not gap["details"].startswith(("skipped", "Would test"))
            for gap in not_checked(d)) for d in devices)
    if partial:
        notes.append(f"Some checks did not run on {_plural(partial, 'device')}. "
                     f"Open a device to see which.")

    return {
        "state": "results",
        "scan": scan,
        "newer": newer,
        "headline": [f"{_plural(len(devices), 'device')} found.", verdict],
        "notes": notes,
    }


def register(app: Flask) -> None:
    """Make these functions available to the templates."""
    app.jinja_env.filters.update(
        humanize=humanize,
        service_label=service_label,
        scan_type_label=scan_type_label,
        duration_text=duration_text,
        iso_time=iso_time,
        readable_time=readable_time,
    )
    app.jinja_env.globals.update(
        report=report, fixes=fixes, not_checked=not_checked, port_risk=port_risk,
    )

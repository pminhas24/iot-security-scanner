"""
The line that says what the CVE check did for a device, in every output.
"""

from .models import DeviceScanResult


def cve_counts(result: DeviceScanResult) -> tuple[int, int, int, int]:
    """
    Count, for one device: (services that named themselves, CVE findings
    of either confidence, services that could not be checked, how many
    of the CVE findings are lower confidence).
    """
    identified = 0
    if result.port_scan:
        identified = sum(
            1 for p in result.port_scan.open_ports
            if p.cpe or p.product
        )
    matches = unavailable = possible = 0
    if result.vulnerability_report:
        for v in result.vulnerability_report.vulnerabilities:
            if v.vuln_type == "cve_match":
                matches += 1
            elif v.vuln_type == "cve_possible":
                matches += 1
                possible += 1
            elif v.vuln_type == "cve_lookup_unavailable":
                unavailable += 1
    return identified, matches, unavailable, possible


def cve_check_line(result: DeviceScanResult, cve_status: str) -> str:
    """
    One line saying what the CVE check did for a device, so that "checked,
    nothing found" can never be confused with "could not check".

    A match is on the version number only, so the wording is "may be
    affected", never that the device is vulnerable.
    """
    if cve_status != "on":
        return f"CVE check: {cve_status}"
    if result.stopped:
        return "CVE check: not finished - the scan was stopped"
    identified, matches, unavailable, possible = cve_counts(result)
    listed = f"may be affected by {matches} CVE(s)"
    if possible:
        listed += f" ({possible} lower confidence)"
    if result.port_scan is None or result.vulnerability_report is None:
        return "CVE check: not run - an earlier step failed"
    open_ports = len(result.port_scan.open_ports)
    if not result.port_scan.answered:
        return "CVE check: not run - the device did not answer"
    if not open_ports:
        return "CVE check: no open ports, nothing to look up"
    # Ports that did not say what runs on them were not checked either.
    unknown = open_ports - identified
    rest = f"{unknown} open port(s) not identified, so NOT checked"
    if identified == 0:
        return f"CVE check: {rest}"
    checked = identified - unavailable
    if unavailable:
        line = (f"CVE check: INCOMPLETE - lookup unavailable for "
                f"{unavailable} of {identified} service(s), "
                f"{listed} in the rest")
    elif matches:
        line = f"CVE check: {checked} service(s) checked, {listed}"
    else:
        line = f"CVE check: {checked} service(s) checked, no known CVEs found"
    return f"{line}; {rest}" if unknown else line

"""
TCP probe — the single home for "what does opening a connection to
(ip, port) tell us?"

Both scanners used to carry a byte-identical socket try/except: one to
decide host liveness, one to decide whether a port is open. That is one
concept smeared across three shallow methods with no seam to test it
through. This module concentrates it.

`probe` returns a *tri-state*, not a boolean, because that is the fact
the socket actually knows:

    OPEN     the connect succeeded
    REFUSED  the peer sent an RST (ConnectionRefusedError) — the host is
             up but nothing is listening on that port
    CLOSED   no usable response: a timeout, an unreachable, any other
             OSError

The distinction between REFUSED and CLOSED is the whole point.
*Policy lives with callers*, not here: liveness treats REFUSED as
"host up", the port scan treats it as "port closed". A boolean return
would force that split back down into the socket layer and re-scatter
the knowledge this module exists to hold.

CLOSED deliberately absorbs timeouts and unreachables. The two current
callers need only these three buckets; if a future consumer needs to
tell a filtered/dropped port from a genuine closed one, a fourth state
(FILTERED) slots in here without touching either caller.

Phase 2 note — fingerprinting / banner grab: a service banner can only
be read from an OPEN result. REFUSED and CLOSED carry no readable byte
stream (there is no established session), so the eventual banner/
signature reader is a *sibling* function in this module — e.g.
`read_banner(ip, port, timeout) -> bytes | None`, called only where
`probe` returned OPEN — not a widening of this tri-state return. The
aggregate pattern of REFUSED-vs-CLOSED across a host's ports may inform
OS/stack fingerprinting later, but that is scan-level inference over
these results, not a per-connection read, so it likewise does not
change this interface.
"""

import socket
from enum import Enum

# Ports whose services announce themselves unprompted on connect.
PASSIVE_BANNER_PORTS = frozenset({21, 22, 23, 554, 9000})

# Ports that need a nudge — a minimal HTTP/1.0 GET — before they'll reply.
ACTIVE_PROBE_PORTS = frozenset({80, 443, 8080, 8443})

_BANNER_READ_CAP = 2048


class ProbeResult(Enum):
    """Outcome of a single TCP connect attempt. See module docstring."""
    OPEN = "open"
    CLOSED = "closed"
    REFUSED = "refused"


def probe(ip_address: str, port: int, timeout: float) -> ProbeResult:
    """
    Attempt a TCP connect to (ip_address, port) and classify the result.

    Args:
        ip_address: Target host.
        port: Target TCP port.
        timeout: Per-connection timeout in seconds.

    Returns:
        ProbeResult.OPEN if the connect succeeds, REFUSED on an RST,
        CLOSED on a timeout / unreachable / other OSError, or for a name
        that cannot be looked up (UnicodeError).
    """
    try:
        with socket.create_connection((ip_address, port), timeout=timeout):
            return ProbeResult.OPEN
    except ConnectionRefusedError:
        return ProbeResult.REFUSED
    except (OSError, UnicodeError):  # OSError includes every timeout
        return ProbeResult.CLOSED


def read_banner(ip_address: str, port: int, timeout: float) -> bytes | None:
    """
    Read a service banner from a port already known to be OPEN (see module
    docstring — this is not a widening of probe()'s tri-state).

    Passive-banner ports (PASSIVE_BANNER_PORTS) are read immediately; ports
    in ACTIVE_PROBE_PORTS are sent a minimal HTTP/1.0 GET first. Any other
    port defaults to the passive-read path.

    Args:
        ip_address: Target host.
        port: Target TCP port.
        timeout: Per-connection timeout in seconds, shared by connect and read.

    Returns:
        Up to 2048 raw bytes, or None on timeout, empty response, or any
        connection error — this function never raises.
    """
    try:
        with socket.create_connection((ip_address, port), timeout=timeout) as conn:
            if port in ACTIVE_PROBE_PORTS:
                conn.sendall(f"GET / HTTP/1.0\r\nHost: {ip_address}\r\n\r\n".encode())
            data = conn.recv(_BANNER_READ_CAP)
    except (socket.timeout, TimeoutError, OSError):
        return None
    return data or None

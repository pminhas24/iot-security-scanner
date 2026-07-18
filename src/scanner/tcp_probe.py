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
        CLOSED on a timeout / unreachable / other OSError.
    """
    try:
        with socket.create_connection((ip_address, port), timeout=timeout):
            return ProbeResult.OPEN
    except ConnectionRefusedError:
        return ProbeResult.REFUSED
    except (socket.timeout, TimeoutError, OSError):
        return ProbeResult.CLOSED

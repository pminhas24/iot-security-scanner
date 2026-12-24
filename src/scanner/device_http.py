"""
HTTP requests to scanned devices. Every one of them goes through get().

A scanned device is not trusted, so a request to it:
- carries nothing from this computer: no .netrc login, no proxy (#44)
- reads a limited amount, for a limited time (#46)
- stays on that device, whatever it redirects to (#46)
"""

import logging
import threading
from typing import Optional
from urllib.parse import urljoin, urlsplit

import requests

logger = logging.getLogger(__name__)

# Enough for any login page or UPnP description.
MAX_BYTES = 512 * 1024
# For the whole request, redirects included. The timeout that requests
# takes starts again with every byte, so a slow device could hold it open.
MAX_SECONDS = 10.0
MAX_REDIRECTS = 4

_CHUNK = 8192


def get(
    url: str,
    timeout: float,
    auth: Optional[tuple[str, str]] = None,
    headers: Optional[dict[str, str]] = None,
) -> requests.Response:
    """
    Fetch a page from a scanned device.

    With auth, redirects are not followed: each one would send the login
    again, and one attempt must be one login.

    Args:
        url: Address of the page, by IP.
        timeout: Longest wait for a connection or for the next data.
        auth: Optional HTTP Basic user name and password.
        headers: Extra request headers.

    Returns:
        The response, its content cut off at MAX_BYTES. A redirect that
        leads off the device is returned as it is.

    Raises:
        requests.exceptions.RequestException: As requests does, and a
            Timeout when MAX_SECONDS pass.
    """
    outcome: list = []
    stop = threading.Event()

    def work() -> None:
        try:
            outcome.append(_fetch(url, timeout, auth, headers, stop))
        except BaseException as e:  # handed to the caller below
            outcome.append(e)

    # A thread, because nothing else bounds a server that sends its headers
    # one byte at a time. A daemon, so that it cannot keep the program open.
    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(MAX_SECONDS)
    if not outcome:
        stop.set()
        raise requests.exceptions.Timeout(
            f"no complete answer from {url} within {MAX_SECONDS:g} s")
    if isinstance(outcome[0], BaseException):
        raise outcome[0]
    return outcome[0]


def same_host(url: str, other: str) -> bool:
    """True if both are http(s) addresses on one host, on any port."""
    try:
        first, second = urlsplit(url), urlsplit(other)
        return (second.scheme in ("http", "https")
                and first.hostname is not None
                and first.hostname == second.hostname)
    except ValueError:
        return False


def _fetch(
    url: str,
    timeout: float,
    auth: Optional[tuple[str, str]],
    headers: Optional[dict[str, str]],
    stop: threading.Event,
) -> requests.Response:
    with requests.Session() as session:
        session.trust_env = False
        # requests looks at redirects even when told not to follow them, and
        # fails on a malformed one.
        session.get_redirect_target = lambda _response: None
        for redirects_left in range(MAX_REDIRECTS, -1, -1):
            response = session.get(
                url, auth=auth, headers=headers, timeout=timeout,
                verify=False, allow_redirects=False, stream=True,
            )
            location = response.headers.get("Location")
            if auth or not redirects_left or not (
                    response.is_redirect and location):
                break
            try:
                target = urljoin(url, location)
            except ValueError:
                break
            if stop.is_set() or not same_host(url, target):
                logger.debug(f"Not following {url} to {location}")
                break
            response.close()
            url = target
        body = b""
        for chunk in response.iter_content(_CHUNK):
            body += chunk
            if len(body) >= MAX_BYTES or stop.is_set():
                break
        response.close()
        # What .content and .text are made from.
        response._content = body[:MAX_BYTES]
        response._content_consumed = True
        return response

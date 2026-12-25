"""Which address ranges the dashboard may scan."""

import ipaddress

# Addresses that are only used inside homes and offices. 100.64.0.0/10 is left
# out on purpose: internet providers share it between their customers.
PRIVATE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",  # RFC 1918
    "169.254.0.0/16",                                 # no router
    "127.0.0.0/8",                                    # this computer
)]
MAX_ADDRESSES = 65536


def allowed_range(text: object) -> str:
    """
    The range in its usual spelling, for example "192.168.1.0/24".

    Raises:
        ValueError: With a message for the user, if it is not a range of
            private IPv4 addresses of a size that can be scanned.
    """
    try:
        if not isinstance(text, str):
            raise ValueError
        network = ipaddress.IPv4Network(text.strip(), strict=False)
    except ValueError:
        raise ValueError(f"{str(text)[:60]!r} is not a network range. It should "
                         f"look like 192.168.1.0/24.") from None
    if not any(network.subnet_of(private) for private in PRIVATE):
        raise ValueError(
            f"{network} is not a home or office network. The dashboard only "
            f"scans private addresses, such as 192.168.1.0/24.")
    if network.num_addresses > MAX_ADDRESSES:
        raise ValueError(f"{network} is too large to scan. The largest range "
                         f"is /16; most home networks are /24.")
    return str(network)

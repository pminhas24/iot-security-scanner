"""The guard in conftest.py really does catch a real socket (#27)."""

import socket

import pytest

from conftest import RealSocketError


@pytest.mark.expects_socket_attempt
def test_creating_a_socket_is_refused_and_recorded(no_real_network):
    with pytest.raises(RealSocketError):
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with pytest.raises(RealSocketError):
        socket.create_connection(("192.0.2.1", 80), timeout=0.1)
    assert len(no_real_network) == 2


def test_the_arp_table_is_never_read_for_real():
    from scanner import arp_table
    assert arp_table.read_neighbours() == {}

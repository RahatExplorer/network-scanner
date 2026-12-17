"""Conventional service names for well-known TCP ports.

A curated, built-in table: it never reads the operating system's services
file (``socket.getservbyport`` differs between systems) and needs no network
access, so the same port always gives the same name everywhere.

A name here is only the service a port number is *conventionally* used for,
based on the IANA registry and common practice. It is an inference from the
port number, not proof of what is running: any application can listen on
any port. Each port has exactly one name; where several services share a
port, the most common current use is listed. Names are lower-case ASCII
letters, digits and hyphens.

This module imports nothing from the package.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

MIN_PORT: Final = 1
MAX_PORT: Final = 65535

# One entry per port, in ascending order. tests/test_known_ports.py checks the
# source for repeated keys, which a dict literal would otherwise silently merge.
KNOWN_TCP_PORTS: Final[Mapping[int, str]] = MappingProxyType(
    {
        20: "ftp-data",
        21: "ftp",
        22: "ssh",
        23: "telnet",
        25: "smtp",
        53: "dns",
        80: "http",
        88: "kerberos",
        110: "pop3",
        111: "rpcbind",
        119: "nntp",
        135: "msrpc",
        139: "netbios-ssn",
        143: "imap",
        179: "bgp",
        389: "ldap",
        443: "https",
        445: "smb",
        465: "smtps",
        515: "lpd",
        548: "afp",
        587: "submission",
        631: "ipp",
        636: "ldaps",
        873: "rsync",
        993: "imaps",
        995: "pop3s",
        1080: "socks",
        1433: "mssql",
        1521: "oracle",
        1723: "pptp",
        1883: "mqtt",
        2049: "nfs",
        2375: "docker",
        3306: "mysql",
        3389: "rdp",
        5060: "sip",
        5432: "postgresql",
        5672: "amqp",
        5900: "vnc",
        5985: "winrm",
        5986: "winrm-https",
        6379: "redis",
        8080: "http-alt",
        8443: "https-alt",
        9092: "kafka",
        9200: "elasticsearch",
        11211: "memcached",
        27017: "mongodb",
    }
)


def conventional_service(port: int) -> str | None:
    """Return the conventional service name for TCP ``port``, or ``None``.

    ``None`` means the port is valid but has no entry in the table.

    Raises:
        TypeError: ``port`` is not exactly an ``int`` (``bool`` is refused).
        ValueError: ``port`` is outside 1-65535.
    """
    if type(port) is not int:
        raise TypeError("port must be an int")
    if not MIN_PORT <= port <= MAX_PORT:
        raise ValueError(f"port must be between {MIN_PORT} and {MAX_PORT}")
    return KNOWN_TCP_PORTS.get(port)

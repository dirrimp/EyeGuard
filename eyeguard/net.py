"""Shared HTTPS transport: every call leaves by the physical interface, not the default route.

The default route is often an on-demand VPN tunnel, and its blips caused false "went dark" alerts.
So both the connection (IP_BOUND_IF, 25 per netinet/in.h) and the DNS lookup (our own UDP query to
public resolvers) are bound to the physical interface. Any failure falls back to the system's normal
behaviour, so this only adds a path. All Supabase/GitHub code must use `opener` from here, not
urllib.request.urlopen()."""

from __future__ import annotations

import contextlib
import http.client
import os
import socket
import struct
import subprocess
import urllib.request

_IP_BOUND_IF = 25

# Two independent providers, tried in order.
_DNS_SERVERS = ("1.1.1.1", "8.8.8.8")


def physical_interface() -> str | None:
    """First non-tunnel interface in scutil --nwi's priority order, or None. Not cached (it can change). Never raises."""
    try:
        out = subprocess.run(["scutil", "--nwi"], capture_output=True,
                              text=True, timeout=5).stdout
    except Exception:
        return None
    for line in out.splitlines():
        if line.startswith("Network interfaces:"):
            for name in line.split(":", 1)[1].split():
                if not name.startswith(("utun", "ppp", "ipsec", "awdl")):
                    return name
    return None


def _bound_udp_socket(iface: str) -> socket.socket:
    ifindex = socket.if_nametoindex(iface)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, _IP_BOUND_IF, ifindex)
    sock.settimeout(3)
    return sock


def _encode_qname(hostname: str) -> bytes:
    out = bytearray()
    for label in hostname.encode("ascii").split(b"."):
        if not label or len(label) > 63:
            raise ValueError(f"bad DNS label in {hostname!r}")
        out += bytes([len(label)]) + label
    out += b"\x00"
    return bytes(out)


def _skip_name(buf: bytes, offset: int) -> int:
    """Offset just past a (possibly compressed) DNS name. Raises on malformed data; the caller then falls back."""
    while True:
        length = buf[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # compression pointer, always 2 bytes
            return offset + 2
        offset += 1 + length


def _dns_query_a(hostname: str, iface: str, server: str) -> str | None:
    """One A query to `server` over `iface`: the first address, or None if the answer is unusable."""
    qname = _encode_qname(hostname)
    txn_id = int.from_bytes(os.urandom(2), "big")
    # header: id, flags(recursion desired), qdcount=1, an/ns/ar=0
    query = (struct.pack(">HHHHHH", txn_id, 0x0100, 1, 0, 0, 0)
              + qname + struct.pack(">HH", 1, 1))  # QTYPE=A, QCLASS=IN
    sock = _bound_udp_socket(iface)
    try:
        sock.sendto(query, (server, 53))
        data, _ = sock.recvfrom(512)
    finally:
        sock.close()

    resp_id, flags, qdcount, ancount = struct.unpack(">HHHH", data[:8])
    if resp_id != txn_id or ancount < 1:
        return None
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(data, offset) + 4  # + QTYPE/QCLASS
    for _ in range(ancount):
        offset = _skip_name(data, offset)
        rtype, _rclass, _ttl, rdlength = struct.unpack(
            ">HHIH", data[offset:offset + 10])
        offset += 10
        if rtype == 1 and rdlength == 4:  # A record
            return ".".join(str(b) for b in data[offset:offset + 4])
        offset += rdlength
    return None


def resolve_via_physical_interface(hostname: str, iface: str) -> str | None:
    """The first answer from _DNS_SERVERS, or None. Swallows every failure: the system resolver is the fallback."""
    for server in _DNS_SERVERS:
        try:
            ip = _dns_query_a(hostname, iface, server)
            if ip:
                return ip
        except Exception:
            continue
    return None


@contextlib.contextmanager
def hardened_dns():
    """For libraries we cannot hand `opener` to (pyicloud): inside the block, getaddrinfo asks via the
    physical interface first and falls back to the system resolver. Always restored on exit.
    Fixes DNS only; the data connection is not bound."""
    original = socket.getaddrinfo
    iface = physical_interface()

    def _patched(host, *args, **kwargs):
        if iface and isinstance(host, str):
            ip = resolve_via_physical_interface(host, iface)
            if ip:
                try:
                    return original(ip, *args, **kwargs)
                except Exception:
                    pass
        return original(host, *args, **kwargs)

    socket.getaddrinfo = _patched
    try:
        yield
    finally:
        socket.getaddrinfo = original


def general_internet_reachable() -> bool:
    """Is any internet reachable (raw TCP to the public resolvers, no DNS)? Only words a later
    "network gap" report; it never gates the real-time gone-dark alert. False means "not confirmed"."""
    iface = physical_interface()
    for ip in _DNS_SERVERS:  # 1.1.1.1 / 8.8.8.8 -- effectively always-up anycast
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if iface:
                sock.setsockopt(socket.IPPROTO_IP, _IP_BOUND_IF,
                                 socket.if_nametoindex(iface))
            sock.settimeout(3)
            sock.connect((ip, 443))
            return True
        except Exception:
            continue
        finally:
            if sock is not None:
                sock.close()
    return False


class _BoundHTTPSConnection(http.client.HTTPSConnection):
    """Connects from the physical interface; falls back to the default route if it cannot."""

    def connect(self):
        iface = physical_interface()
        if not iface:
            super().connect()
            return
        try:
            ifindex = socket.if_nametoindex(iface)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.IPPROTO_IP, _IP_BOUND_IF, ifindex)
            if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(self.timeout)
            # Resolve over the same interface; TLS still checks the real host name.
            target = resolve_via_physical_interface(self.host, iface) or self.host
            sock.connect((target, self.port))
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except OSError:
            super().connect()  # bind/connect on the physical interface failed


class _BoundHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_BoundHTTPSConnection, req)


opener = urllib.request.build_opener(_BoundHTTPSHandler)

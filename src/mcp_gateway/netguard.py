"""Server-side request forgery (SSRF) guard for URL arguments.

Many MCP tools fetch a URL the model chose (``fetch``, browsers, webhooks, HTTP
clients). A prompt injection can make the model point such a tool at the cloud
metadata service, the admin panel on localhost or another machine on the private
network. A regex like ``^http://169\\.254\\.`` is easy to bypass
(``http://0xa9fea9fe/``, ``http://[::ffff:169.254.169.254]/``, ``http://2852039166/``,
upper case, user-info tricks), so this module parses the URL the way an HTTP
client would and checks the address it names.

Host names are checked against a deny list of well-known internal names. They are
not resolved through DNS by default: the upstream resolves the name again when it
connects, so a lookup here would not stop DNS rebinding and would leak queries.
Turn on ``resolve_dns`` to also refuse names that currently resolve to private
addresses.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any
from urllib.parse import urlsplit

from mcp_gateway.normalize import fold

_URL_IN_TEXT = re.compile(r"\b(?:[a-z][a-z0-9+.-]{1,15})://[^\s\"'<>`]+", re.IGNORECASE)
_DANGEROUS_SCHEMES = {
    "file", "gopher", "dict", "tftp", "ldap", "ldaps", "smb", "jar", "netdoc", "php",
    "expect", "phar", "telnet",
}
_NETWORK_SCHEMES = {"http", "https", "ws", "wss", "ftp", "ftps", "sftp"}
_BARE_HOST = re.compile(
    r"^(\[[0-9a-f:.]+\]|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(:\d{1,5})?(/|$)", re.IGNORECASE
)
_INTERNAL_NAMES = (
    "localhost", "*.localhost", "localhost.localdomain", "*.local", "*.internal",
    "*.intranet", "*.corp", "*.lan", "*.home.arpa", "metadata", "metadata.google.internal",
    "metadata.goog", "instance-data", "instance-data.ec2.internal", "kubernetes",
    "kubernetes.default", "kubernetes.default.svc", "*.svc.cluster.local",
    "*.nip.io", "*.sslip.io", "*.xip.io", "*.localtest.me", "*.lvh.me",
)
# Addresses that are public in the IANA sense but serve cloud metadata.
_METADATA_ADDRESSES = {
    ipaddress.ip_address("169.254.169.254"), ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"), ipaddress.ip_address("192.0.0.192"),
    ipaddress.ip_address("fd00:ec2::254"),
}


@dataclass(frozen=True)
class UrlProblem:
    path: str
    url: str
    reason: str


def _parse_ipv4_loose(host: str) -> ipaddress.IPv4Address | None:
    """Parse the IPv4 spellings that inet_aton (and so curl, browsers) accept.

    ``2852039166``, ``0xa9fea9fe``, ``0251.0376.0251.0376``, ``169.254.43518``.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or any(p == "" for p in parts):
        return None
    nums: list[int] = []
    for p in parts:
        try:
            if p.lower().startswith("0x"):
                nums.append(int(p[2:] or "0", 16))
            elif len(p) > 1 and p.startswith("0"):
                nums.append(int(p, 8))
            else:
                nums.append(int(p, 10))
        except ValueError:
            return None
    limits = {1: [2**32], 2: [2**8, 2**24], 3: [2**8, 2**8, 2**16], 4: [2**8] * 4}[len(nums)]
    if any(n < 0 or n >= lim for n, lim in zip(nums, limits, strict=True)):
        return None
    value = 0
    for n, lim in zip(nums, limits, strict=True):
        value = value * lim + n
    return ipaddress.IPv4Address(value)


def parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    host = host.strip("[]")
    host = host.split("%", 1)[0]  # IPv6 zone id
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return _parse_ipv4_loose(host)


def is_internal_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped or ip.sixtofour
        if mapped is not None:
            return is_internal_ip(mapped)
        if ip.teredo:
            return True
        # NAT64 well-known prefix embeds an IPv4 address in the last 32 bits.
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            return is_internal_ip(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return (
        ip in _METADATA_ADDRESSES
        or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"))
    )


class UrlGuard:
    def __init__(
        self,
        *,
        allow_hosts: Iterable[str] = (),
        deny_hosts: Iterable[str] = (),
        resolve_dns: bool = False,
    ) -> None:
        self.allow_hosts = [h.lower() for h in allow_hosts]
        self.deny_hosts = [h.lower() for h in (*_INTERNAL_NAMES, *deny_hosts)]
        self.resolve_dns = resolve_dns

    def check_url(self, url: str) -> str | None:
        """Return why the URL is refused, or None if it may be fetched."""
        text = fold(url).strip()
        try:
            parts = urlsplit(text)
        except ValueError:
            return "malformed URL"
        scheme = parts.scheme.lower()
        if scheme in _DANGEROUS_SCHEMES:
            return f"{scheme}: URLs are not allowed"
        if scheme not in _NETWORK_SCHEMES:
            return None
        # Parsers disagree on "\\" and "@" in the authority, so check every reading.
        hosts: list[str] = []
        for candidate in (text, text.replace("\\", "/")):
            try:
                h = (urlsplit(candidate).hostname or "").rstrip(".").lower()
            except ValueError:
                return "malformed URL"
            if h and h not in hosts:
                hosts.append(h)
        if not hosts:
            return "URL has no host"
        for host in hosts:
            reason = self._check_host(host)
            if reason:
                return reason
        return None

    def _check_host(self, host: str) -> str | None:
        if any(fnmatchcase(host, pat) for pat in self.allow_hosts):
            return None
        ip = parse_ip(host)
        if ip is not None:
            if is_internal_ip(ip):
                return f"{host} is a private, loopback, link-local or metadata address"
            return None
        if any(fnmatchcase(host, pat) for pat in self.deny_hosts):
            return f"{host} is an internal host name"
        if self.resolve_dns:
            try:
                infos = socket.getaddrinfo(host, None)
            except OSError:
                return None
            for info in infos:
                addr = parse_ip(str(info[4][0]))
                if addr is not None and is_internal_ip(addr):
                    return f"{host} resolves to an internal address"
        return None

    def check_arguments(self, arguments: Mapping[str, Any]) -> list[UrlProblem]:
        problems: list[UrlProblem] = []
        for path, text in _string_leaves(arguments):
            for url in _urls_in(text):
                reason = self.check_url(url)
                if reason:
                    problems.append(UrlProblem(path, url[:200], reason))
        return problems


def _urls_in(text: str) -> Iterator[str]:
    folded = fold(text)
    stripped = folded.strip()
    # A value that is a URL on its own, including ones the regex would not find
    # (e.g. "file:///etc/passwd" has no "//" host part issue, but "file:/etc/passwd" does).
    if re.match(r"^[a-z][a-z0-9+.-]{1,15}:", stripped, re.IGNORECASE) and " " not in stripped:
        yield stripped
    elif _BARE_HOST.match(stripped):
        # "169.254.169.254/latest" with no scheme: many fetch tools add http:// themselves.
        yield "http://" + stripped
    for m in _URL_IN_TEXT.finditer(folded):
        if m.group(0) != stripped:
            yield m.group(0)


def _string_leaves(value: Any, path: str = "") -> Iterator[tuple[str, str]]:
    stack: list[tuple[str, Any]] = [(path or "(root)", value)]
    while stack:
        p, v = stack.pop()
        if isinstance(v, str):
            yield p, v
        elif isinstance(v, Mapping):
            stack.extend((f"{p}.{k}" if p != "(root)" else str(k), x) for k, x in v.items())
        elif isinstance(v, list | tuple):
            stack.extend((f"{p}[{i}]", x) for i, x in enumerate(v))

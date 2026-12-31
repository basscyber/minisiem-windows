"""Canonical IP address constants used by telemetry normalization."""
from ipaddress import IPv4Address, IPv6Address

UNSPECIFIED_IPV4 = IPv4Address(0).compressed
LOOPBACK_IPV4 = IPv4Address(1).compressed
LOOPBACK_IPV6 = IPv6Address(1).compressed

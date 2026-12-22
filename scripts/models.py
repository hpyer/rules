"""Core data structures for Mihomo rule sets."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Union

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass
class RuleSetData:
    """Normalized internal representation of a rule group."""

    name: str
    description: str = ""
    exact_domains: set[str] = field(default_factory=set)
    suffix_domains: set[str] = field(default_factory=set)
    wildcard_domains: set[str] = field(default_factory=set)
    ipv4_cidrs: set[ipaddress.IPv4Network] = field(default_factory=set)
    ipv6_cidrs: set[ipaddress.IPv6Network] = field(default_factory=set)
    classical_extras: set[str] = field(default_factory=set)

    def merge(self, other: "RuleSetData") -> None:
        self.exact_domains.update(other.exact_domains)
        self.suffix_domains.update(other.suffix_domains)
        self.wildcard_domains.update(other.wildcard_domains)
        self.ipv4_cidrs.update(other.ipv4_cidrs)
        self.ipv6_cidrs.update(other.ipv6_cidrs)
        self.classical_extras.update(other.classical_extras)

    @property
    def domain_count(self) -> int:
        return len(self.exact_domains) + len(self.suffix_domains) + len(self.wildcard_domains)

    @property
    def ip_count(self) -> int:
        return len(self.ipv4_cidrs) + len(self.ipv6_cidrs)

    @property
    def classical_count(self) -> int:
        return self.domain_count + self.ip_count + len(self.classical_extras)

    def has_domains(self) -> bool:
        return self.domain_count > 0

    def has_ips(self) -> bool:
        return self.ip_count > 0

    def has_classical(self) -> bool:
        return self.classical_count > 0

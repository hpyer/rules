"""Multi-format upstream rule parsers (Clash YAML, Classical, Text, AdGuard DNS, MRS)."""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable

import yaml

from .models import RuleSetData

# Valid DNS label / domain pattern (supports punycode and underscores in service labels)
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_WILDCARD_LABEL_RE = re.compile(r"^(\*|[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)$")

# Classical rule types that cannot be represented in Mihomo domain/ipcidr behaviors
_CLASSICAL_PASSTHROUGH_TYPES = {
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "DOMAIN-WILDCARD",
    "IP-ASN",
    "DST-PORT",
    "SRC-PORT",
    "SRC-IP-CIDR",
    "PROCESS-NAME",
    "PROCESS-PATH",
    "NETWORK",
    "UID",
}

# AdGuard modifiers that are safe for DNS-level domain blocking
_ADGUARD_SAFE_MODIFIERS = {"important", "all", "document", "popup"}


def normalize_domain(raw: str) -> str | None:
    """Normalize and validate a plain domain name. Returns None if invalid."""
    d = raw.strip().lower().strip(".")
    if not d or len(d) > 253 or "." not in d:
        return None
    if any(ch in d for ch in (" ", "\t", "/", ":", "?", "#", "@", "[", "]")):
        return None
    # Reject bare IP addresses here; callers handle IPs separately
    try:
        ipaddress.ip_address(d)
        return None
    except ValueError:
        pass
    labels = d.split(".")
    if all(_LABEL_RE.match(lbl) for lbl in labels):
        return d
    return None


def normalize_wildcard_domain(raw: str) -> str | None:
    """Normalize and validate a Mihomo wildcard domain (e.g. '*.example.com')."""
    d = raw.strip().lower().strip(".")
    if not d or len(d) > 253 or "*" not in d or "." not in d:
        return None
    if any(ch in d for ch in (" ", "\t", "/", ":", "?", "#", "@")):
        return None
    labels = d.split(".")
    if labels[-1] == "*":
        return None
    if all(_WILDCARD_LABEL_RE.match(lbl) for lbl in labels):
        return d
    return None


def parse_ip_cidr(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Parse an IP address or CIDR string into an IPv4Network/IPv6Network."""
    s = raw.strip()
    if not s:
        return None
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def add_single_rule(target: RuleSetData, raw_line: str) -> bool:
    """Parse a single Clash/Mihomo/QX/domain/IP rule line and add it to target."""
    line = raw_line.strip()
    if not line or line.startswith(("#", ";", "//", "!")):
        return False

    # Strip inline comments
    if " #" in line:
        line = line.split(" #", 1)[0].strip()
    elif "\t#" in line:
        line = line.split("\t#", 1)[0].strip()

    # Strip YAML list bullet if present
    if line.startswith("- "):
        line = line[2:].strip()
    line = line.strip("'\"")
    if not line:
        return False

    # Case 1: Comma-separated classical rule (Clash / Quantumult X / Surge)
    if "," in line:
        parts = [p.strip() for p in line.split(",")]
        rtype = parts[0].upper()
        if len(parts) < 2:
            return False
        value = parts[1].strip()

        if rtype in ("DOMAIN", "HOST"):
            dom = normalize_domain(value)
            if dom:
                target.exact_domains.add(dom)
                return True
            return False

        if rtype in ("DOMAIN-SUFFIX", "HOST-SUFFIX"):
            dom = normalize_domain(value)
            if dom:
                target.suffix_domains.add(dom)
                return True
            return False

        if rtype in ("DOMAIN-KEYWORD", "HOST-KEYWORD"):
            if value:
                target.classical_extras.add(f"DOMAIN-KEYWORD,{value.lower()}")
                return True
            return False

        if rtype == "DOMAIN-WILDCARD":
            wc = normalize_wildcard_domain(value)
            if wc:
                target.wildcard_domains.add(wc)
                return True
            return False

        if rtype in ("IP-CIDR", "IP-CIDR6", "IP6-CIDR"):
            net = parse_ip_cidr(value)
            if net is not None:
                if isinstance(net, ipaddress.IPv4Network):
                    target.ipv4_cidrs.add(net)
                else:
                    target.ipv6_cidrs.add(net)
                return True
            return False

        if rtype in _CLASSICAL_PASSTHROUGH_TYPES:
            # Keep type and value; preserve no-resolve if present for IP-ASN/SRC-IP-CIDR
            extra_flags = [p for p in parts[2:] if p.lower() == "no-resolve"]
            entry = ",".join([rtype, value, *extra_flags])
            target.classical_extras.add(entry)
            return True

        return False

    # Case 2: Mihomo domain behavior syntax: +.example.com / .example.com / *.example.com
    if line.startswith("+."):
        dom = normalize_domain(line[2:])
        if dom:
            target.suffix_domains.add(dom)
            return True
        return False

    if line.startswith("."):
        dom = normalize_domain(line[1:])
        if dom:
            target.suffix_domains.add(dom)
            return True
        return False

    if "*" in line:
        wc = normalize_wildcard_domain(line)
        if wc:
            target.wildcard_domains.add(wc)
            return True
        return False

    # Case 3: Bare IP / CIDR
    net = parse_ip_cidr(line)
    if net is not None:
        if isinstance(net, ipaddress.IPv4Network):
            target.ipv4_cidrs.add(net)
        else:
            target.ipv6_cidrs.add(net)
        return True

    # Case 4: Bare domain
    dom = normalize_domain(line)
    if dom:
        target.exact_domains.add(dom)
        return True

    return False


def parse_clash_yaml(content: str, name: str = "") -> RuleSetData:
    """Parse a Clash/Mihomo YAML rule-provider file (with `payload:` key)."""
    rs = RuleSetData(name=name)
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError:
        # Fallback to line-by-line parsing if YAML has minor formatting issues
        return parse_text_lines(content.splitlines(), name=name)

    if isinstance(data, dict) and isinstance(data.get("payload"), list):
        for item in data["payload"]:
            if isinstance(item, str):
                add_single_rule(rs, item)
        return rs

    if isinstance(data, list):
        for item in data:
            if isinstance(item, str):
                add_single_rule(rs, item)
        return rs

    return parse_text_lines(content.splitlines(), name=name)


def parse_text_lines(lines: Iterable[str], name: str = "") -> RuleSetData:
    """Parse plain text rules (classical, domain list, or ipcidr list)."""
    rs = RuleSetData(name=name)
    for line in lines:
        add_single_rule(rs, line)
    return rs


def _parse_adguard_entry(line: str) -> tuple[str, str, str] | None:
    """Parse one AdGuard/ABP/Hosts line.

    Returns (kind, match_type, domain) where:
      - kind: 'block' or 'allow'
      - match_type: 'suffix' or 'exact'
    Returns None if the line is a comment, cosmetic rule, path rule, or unsupported modifier.
    """
    s = line.strip()
    if not s or s.startswith(("!", "#", "[")):
        return None

    # Ignore cosmetic / HTML / scriptlet rules
    if any(tok in s for tok in ("##", "#@#", "#?#", "#$#", "#%#", "$$")):
        return None

    kind = "block"
    if s.startswith("@@"):
        kind = "allow"
        s = s[2:].strip()

    # Check modifiers after '$'
    if "$" in s:
        rule_part, mod_part = s.split("$", 1)
        mods = {m.strip().lower() for m in mod_part.split(",") if m.strip()}
        # Skip page-scoped modifiers (e.g. third-party, script, domain=...) to avoid false positives
        if not mods or not mods.issubset(_ADGUARD_SAFE_MODIFIERS):
            return None
        s = rule_part.strip()

    # Skip regex or path-specific rules
    if s.startswith("/") and s.endswith("/"):
        return None

    # Hosts format: 0.0.0.0 example.com / 127.0.0.1 example.com
    if s.startswith(("0.0.0.0 ", "0.0.0.0\t", "127.0.0.1 ", "127.0.0.1\t")):
        parts = s.split()
        if len(parts) >= 2:
            dom = normalize_domain(parts[1])
            if dom and dom not in ("localhost", "localhost.localdomain"):
                return (kind, "exact", dom)
        return None

    # AdGuard domain suffix: ||example.com^ or ||example.com
    if s.startswith("||"):
        body = s[2:]
        if body.endswith("^"):
            body = body[:-1]
        if "/" in body or "*" in body or "^" in body:
            return None
        dom = normalize_domain(body)
        if dom:
            return (kind, "suffix", dom)
        return None

    # Exact anchored domain: |example.com^
    if s.startswith("|"):
        body = s[1:]
        if body.endswith("^"):
            body = body[:-1]
        if "/" in body or "*" in body or "^" in body:
            return None
        dom = normalize_domain(body)
        if dom:
            return (kind, "exact", dom)
        return None

    # Plain domain line (with optional trailing ^)
    if s.endswith("^"):
        s = s[:-1]
    if "/" in s or "*" in s or "^" in s:
        return None
    dom = normalize_domain(s)
    if dom:
        return (kind, "suffix", dom)
    return None


def _is_covered_by_suffix(domain: str, suffixes: set[str]) -> bool:
    """Return True if domain equals or is a subdomain of any suffix in suffixes."""
    if domain in suffixes:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in suffixes:
            return True
    return False


def parse_adguard_dns(
    content: str,
    allow_contents: Iterable[str] = (),
    name: str = "",
) -> RuleSetData:
    """Parse AdGuard/GOODBYEADS DNS blocklists and apply allowlist exclusions."""
    rs = RuleSetData(name=name)
    allow_exact: set[str] = set()
    allow_suffix: set[str] = set()

    for raw in content.splitlines():
        parsed = _parse_adguard_entry(raw)
        if not parsed:
            continue
        kind, match_type, dom = parsed
        if kind == "allow":
            if match_type == "suffix":
                allow_suffix.add(dom)
            else:
                allow_exact.add(dom)
        else:
            if match_type == "suffix":
                rs.suffix_domains.add(dom)
            else:
                rs.exact_domains.add(dom)

    for allow_text in allow_contents:
        for raw in allow_text.splitlines():
            parsed = _parse_adguard_entry(raw)
            if not parsed:
                continue
            _, match_type, dom = parsed
            if match_type == "suffix":
                allow_suffix.add(dom)
            else:
                allow_exact.add(dom)

    if allow_exact or allow_suffix:
        rs.exact_domains = {
            d for d in rs.exact_domains if d not in allow_exact and not _is_covered_by_suffix(d, allow_suffix)
        }
        rs.suffix_domains = {
            d for d in rs.suffix_domains if d not in allow_exact and not _is_covered_by_suffix(d, allow_suffix)
        }

    return rs


def parse_content(
    content: str,
    fmt: str = "auto",
    allow_contents: Iterable[str] = (),
    name: str = "",
) -> RuleSetData:
    """Dispatch parser according to declared format."""
    fmt_l = (fmt or "auto").lower()
    if fmt_l == "adguard_dns":
        return parse_adguard_dns(content, allow_contents=allow_contents, name=name)
    if fmt_l in ("clash_yaml", "yaml"):
        return parse_clash_yaml(content, name=name)
    if fmt_l in ("classical", "domain_text", "ipcidr_text", "text", "list"):
        return parse_text_lines(content.splitlines(), name=name)

    # auto detection
    head = content[:2048]
    if re.search(r"(?m)^payload\s*:", head):
        return parse_clash_yaml(content, name=name)
    if re.search(r"(?m)^\|\|[a-zA-Z0-9.-]+\^", head):
        return parse_adguard_dns(content, allow_contents=allow_contents, name=name)
    return parse_text_lines(content.splitlines(), name=name)

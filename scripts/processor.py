"""Manual override engine (global_remove, move, remove, add) and rule optimizer."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

import yaml

from .models import RuleSetData
from .parsers import add_single_rule, normalize_domain, normalize_wildcard_domain, parse_ip_cidr


def _matches_domain_or_subdomain(candidate: str, target: str) -> bool:
    return candidate == target or candidate.endswith("." + target)


def _remove_spec_from_ruleset(
    rs: RuleSetData,
    raw_rule: str,
    include_subdomains: bool = False,
) -> int:
    """Remove a rule specification from a RuleSetData. Returns count of removed items."""
    removed = 0
    tmp = RuleSetData(name="_tmp")
    if not add_single_rule(tmp, raw_rule):
        return 0

    # 1. Suffix domains
    for dom in tmp.suffix_domains:
        if include_subdomains:
            before = rs.domain_count
            rs.suffix_domains = {d for d in rs.suffix_domains if not _matches_domain_or_subdomain(d, dom)}
            rs.exact_domains = {d for d in rs.exact_domains if not _matches_domain_or_subdomain(d, dom)}
            rs.wildcard_domains = {
                d for d in rs.wildcard_domains if not _matches_domain_or_subdomain(d.lstrip("*."), dom)
            }
            removed += before - rs.domain_count
        else:
            if dom in rs.suffix_domains:
                rs.suffix_domains.remove(dom)
                removed += 1
            if dom in rs.exact_domains:
                rs.exact_domains.remove(dom)
                removed += 1

    # 2. Exact domains
    for dom in tmp.exact_domains:
        if include_subdomains:
            before = rs.domain_count
            rs.suffix_domains = {d for d in rs.suffix_domains if not _matches_domain_or_subdomain(d, dom)}
            rs.exact_domains = {d for d in rs.exact_domains if not _matches_domain_or_subdomain(d, dom)}
            rs.wildcard_domains = {
                d for d in rs.wildcard_domains if not _matches_domain_or_subdomain(d.lstrip("*."), dom)
            }
            removed += before - rs.domain_count
        else:
            if dom in rs.exact_domains:
                rs.exact_domains.remove(dom)
                removed += 1
            if dom in rs.suffix_domains:
                rs.suffix_domains.remove(dom)
                removed += 1

    # 3. Wildcard domains
    for wc in tmp.wildcard_domains:
        if wc in rs.wildcard_domains:
            rs.wildcard_domains.remove(wc)
            removed += 1

    # 4. IP CIDRs
    for net4 in tmp.ipv4_cidrs:
        if net4 in rs.ipv4_cidrs:
            rs.ipv4_cidrs.remove(net4)
            removed += 1
    for net6 in tmp.ipv6_cidrs:
        if net6 in rs.ipv6_cidrs:
            rs.ipv6_cidrs.remove(net6)
            removed += 1

    # 5. Classical extras
    for extra in tmp.classical_extras:
        if extra in rs.classical_extras:
            rs.classical_extras.remove(extra)
            removed += 1

    return removed


def _parse_override_item(item: Any) -> tuple[str, bool]:
    """Parse an override item (either a string or a dict {rule, include_subdomains})."""
    if isinstance(item, str):
        return item.strip(), False
    if isinstance(item, dict):
        rule = str(item.get("rule", "")).strip()
        inc_sub = bool(item.get("include_subdomains", False))
        return rule, inc_sub
    return "", False


def _read_list_file(path: Path) -> list[str]:
    if not path.is_file():
        return []
    lines: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith(("#", ";", "//", "!")):
            lines.append(s)
    return lines


def apply_overrides(
    groups: dict[str, RuleSetData],
    overrides_path: Path | None = None,
    custom_dir: Path | None = None,
) -> dict[str, int]:
    """Apply manual overrides from overrides.yaml and custom/ directory.

    Execution order:
      1. global_remove (overrides.yaml + custom/global_remove.list)
      2. move (remove from source groups, then add to destination group)
      3. remove (per-group from overrides.yaml + custom/remove/<Group>.list)
      4. add (per-group from overrides.yaml + custom/add/<Group>.list)
    """
    stats = {"global_removed": 0, "moved": 0, "removed": 0, "added": 0}
    cfg: dict[str, Any] = {}
    if overrides_path and overrides_path.is_file():
        loaded = yaml.safe_load(overrides_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            cfg = loaded

    # 1. global_remove
    global_items: list[tuple[str, bool]] = []
    for item in cfg.get("global_remove") or []:
        rule, inc_sub = _parse_override_item(item)
        if rule:
            global_items.append((rule, inc_sub))
    if custom_dir:
        for rule in _read_list_file(custom_dir / "global_remove.list"):
            global_items.append((rule, False))

    for rule, inc_sub in global_items:
        for rs in groups.values():
            stats["global_removed"] += _remove_spec_from_ruleset(rs, rule, include_subdomains=inc_sub)

    # 2. move (cross-group reassignment)
    for item in cfg.get("move") or []:
        if not isinstance(item, dict):
            continue
        rule = str(item.get("rule", "")).strip()
        to_group = str(item.get("to", "")).strip()
        if not rule or not to_group:
            continue
        if to_group not in groups:
            groups[to_group] = RuleSetData(name=to_group)
        inc_sub = bool(item.get("include_subdomains", False))
        from_groups = item.get("from")
        if isinstance(from_groups, str):
            source_names = [from_groups]
        elif isinstance(from_groups, list):
            source_names = [str(g) for g in from_groups]
        else:
            source_names = [g for g in groups.keys() if g != to_group]

        for src in source_names:
            if src in groups and src != to_group:
                _remove_spec_from_ruleset(groups[src], rule, include_subdomains=inc_sub)

        if add_single_rule(groups[to_group], rule):
            stats["moved"] += 1

    # 3. per-group remove
    remove_map = cfg.get("remove") or {}
    if isinstance(remove_map, dict):
        for gname, items in remove_map.items():
            if gname not in groups or not items:
                continue
            for item in items:
                rule, inc_sub = _parse_override_item(item)
                if rule:
                    stats["removed"] += _remove_spec_from_ruleset(
                        groups[gname], rule, include_subdomains=inc_sub
                    )

    if custom_dir and (custom_dir / "remove").is_dir():
        for fpath in sorted((custom_dir / "remove").glob("*.list")):
            gname = fpath.stem
            if gname not in groups:
                continue
            for rule in _read_list_file(fpath):
                stats["removed"] += _remove_spec_from_ruleset(groups[gname], rule, include_subdomains=False)

    # 4. per-group add
    add_map = cfg.get("add") or {}
    if isinstance(add_map, dict):
        for gname, items in add_map.items():
            if not items:
                continue
            if gname not in groups:
                groups[gname] = RuleSetData(name=gname)
            for item in items:
                rule, _ = _parse_override_item(item)
                if rule and add_single_rule(groups[gname], rule):
                    stats["added"] += 1

    if custom_dir and (custom_dir / "add").is_dir():
        for fpath in sorted((custom_dir / "add").glob("*.list")):
            gname = fpath.stem
            if gname not in groups:
                groups[gname] = RuleSetData(name=gname)
            for rule in _read_list_file(fpath):
                if add_single_rule(groups[gname], rule):
                    stats["added"] += 1

    return stats


def _has_parent_suffix(domain: str, suffix_set: set[str], include_self: bool = False) -> bool:
    if include_self and domain in suffix_set:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in suffix_set:
            return True
    return False


def optimize_ruleset(rs: RuleSetData) -> RuleSetData:
    """Deduplicate redundant subdomains and collapse overlapping IP CIDRs."""
    # 1. Remove redundant deeper suffix domains covered by a shorter parent suffix
    pruned_suffixes = {
        d for d in rs.suffix_domains if not _has_parent_suffix(d, rs.suffix_domains, include_self=False)
    }

    # 2. Remove exact domains already covered by a suffix domain
    pruned_exact = {
        d for d in rs.exact_domains if not _has_parent_suffix(d, pruned_suffixes, include_self=True)
    }

    # 3. Remove wildcard domains already covered by a suffix domain
    pruned_wildcards = set()
    for wc in rs.wildcard_domains:
        base = wc.lstrip("*.")
        if not _has_parent_suffix(base, pruned_suffixes, include_self=True):
            pruned_wildcards.add(wc)

    # 4. Collapse IPv4 and IPv6 CIDRs
    collapsed_v4 = set(ipaddress.collapse_addresses(rs.ipv4_cidrs)) if rs.ipv4_cidrs else set()
    collapsed_v6 = set(ipaddress.collapse_addresses(rs.ipv6_cidrs)) if rs.ipv6_cidrs else set()

    rs.suffix_domains = pruned_suffixes
    rs.exact_domains = pruned_exact
    rs.wildcard_domains = pruned_wildcards
    rs.ipv4_cidrs = collapsed_v4
    rs.ipv6_cidrs = collapsed_v6
    return rs

"""Mihomo rule-set exporter (yaml, list/text) and MRS binary compiler."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from .models import RuleSetData


@dataclass
class ExportedGroupFiles:
    """Relative paths (under output root) of generated files for one group."""

    name: str
    description: str
    domain_count: int
    ip_count: int
    classical_count: int
    domain_yaml: str | None = None
    domain_list: str | None = None
    domain_mrs: str | None = None
    ipcidr_yaml: str | None = None
    ipcidr_list: str | None = None
    ipcidr_mrs: str | None = None
    classical_yaml: str | None = None
    classical_list: str | None = None
    file_sizes: dict[str, int] | None = None


def _write_yaml_payload(path: Path, entries: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write("payload:\n")
        for item in entries:
            escaped = item.replace("'", "''")
            f.write(f"  - '{escaped}'\n")


def _write_text_list(path: Path, entries: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for item in entries:
            f.write(f"{item}\n")


def compile_mrs(
    mihomo_bin: str,
    behavior: str,
    input_text_path: Path,
    output_mrs_path: Path,
) -> None:
    """Invoke `mihomo convert-ruleset` to compile a text ruleset into .mrs binary."""
    output_mrs_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        mihomo_bin,
        "convert-ruleset",
        behavior,
        "text",
        str(input_text_path),
        str(output_mrs_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"mihomo convert-ruleset failed for {input_text_path} -> {output_mrs_path}: "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )


def decompile_mrs_to_text(
    mihomo_bin: str,
    behavior: str,
    input_mrs_path: Path,
    output_text_path: Path,
) -> str:
    """Invoke `mihomo convert-ruleset` to inspect/decompile an upstream .mrs file."""
    cmd = [
        mihomo_bin,
        "convert-ruleset",
        behavior,
        "mrs",
        str(input_mrs_path),
        str(output_text_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"mihomo decompile failed for {input_mrs_path}: {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return output_text_path.read_text(encoding="utf-8")


def build_domain_entries(rs: RuleSetData) -> list[str]:
    entries: list[str] = []
    entries.extend(f"+.{d}" for d in sorted(rs.suffix_domains))
    entries.extend(sorted(rs.exact_domains))
    entries.extend(sorted(rs.wildcard_domains))
    return entries


def build_ipcidr_entries(rs: RuleSetData) -> list[str]:
    v4 = [str(n) for n in sorted(rs.ipv4_cidrs, key=lambda n: (int(n.network_address), n.prefixlen))]
    v6 = [str(n) for n in sorted(rs.ipv6_cidrs, key=lambda n: (int(n.network_address), n.prefixlen))]
    return v4 + v6


def build_classical_entries(rs: RuleSetData) -> list[str]:
    entries: list[str] = []
    entries.extend(f"DOMAIN-SUFFIX,{d}" for d in sorted(rs.suffix_domains))
    entries.extend(f"DOMAIN,{d}" for d in sorted(rs.exact_domains))
    entries.extend(f"DOMAIN-WILDCARD,{d}" for d in sorted(rs.wildcard_domains))
    entries.extend(sorted(rs.classical_extras))
    for net4 in sorted(rs.ipv4_cidrs, key=lambda n: (int(n.network_address), n.prefixlen)):
        entries.append(f"IP-CIDR,{net4},no-resolve")
    for net6 in sorted(rs.ipv6_cidrs, key=lambda n: (int(n.network_address), n.prefixlen)):
        entries.append(f"IP-CIDR6,{net6},no-resolve")
    return entries


def export_ruleset(
    rs: RuleSetData,
    output_root: Path,
    mihomo_bin: str | None = None,
    skip_mrs: bool = False,
) -> ExportedGroupFiles:
    """Export one RuleSetData into Mihomo domain/ipcidr/classical formats."""
    info = ExportedGroupFiles(
        name=rs.name,
        description=rs.description,
        domain_count=rs.domain_count,
        ip_count=rs.ip_count,
        classical_count=rs.classical_count,
        file_sizes={},
    )

    # 1. domain behavior
    domain_entries = build_domain_entries(rs)
    if domain_entries:
        rel_yaml = f"mihomo/domain/{rs.name}.yaml"
        rel_list = f"mihomo/domain/{rs.name}.list"
        p_yaml = output_root / rel_yaml
        p_list = output_root / rel_list
        _write_yaml_payload(p_yaml, domain_entries)
        _write_text_list(p_list, domain_entries)
        info.domain_yaml = rel_yaml
        info.domain_list = rel_list
        info.file_sizes[rel_yaml] = p_yaml.stat().st_size
        info.file_sizes[rel_list] = p_list.stat().st_size

        if not skip_mrs and mihomo_bin:
            rel_mrs = f"mihomo/domain/{rs.name}.mrs"
            p_mrs = output_root / rel_mrs
            compile_mrs(mihomo_bin, "domain", p_list, p_mrs)
            info.domain_mrs = rel_mrs
            info.file_sizes[rel_mrs] = p_mrs.stat().st_size

    # 2. ipcidr behavior
    ip_entries = build_ipcidr_entries(rs)
    if ip_entries:
        rel_yaml = f"mihomo/ipcidr/{rs.name}.yaml"
        rel_list = f"mihomo/ipcidr/{rs.name}.list"
        p_yaml = output_root / rel_yaml
        p_list = output_root / rel_list
        _write_yaml_payload(p_yaml, ip_entries)
        _write_text_list(p_list, ip_entries)
        info.ipcidr_yaml = rel_yaml
        info.ipcidr_list = rel_list
        info.file_sizes[rel_yaml] = p_yaml.stat().st_size
        info.file_sizes[rel_list] = p_list.stat().st_size

        if not skip_mrs and mihomo_bin:
            rel_mrs = f"mihomo/ipcidr/{rs.name}.mrs"
            p_mrs = output_root / rel_mrs
            compile_mrs(mihomo_bin, "ipcidr", p_list, p_mrs)
            info.ipcidr_mrs = rel_mrs
            info.file_sizes[rel_mrs] = p_mrs.stat().st_size

    # 3. classical behavior
    classical_entries = build_classical_entries(rs)
    if classical_entries:
        rel_yaml = f"mihomo/classical/{rs.name}.yaml"
        rel_list = f"mihomo/classical/{rs.name}.list"
        p_yaml = output_root / rel_yaml
        p_list = output_root / rel_list
        _write_yaml_payload(p_yaml, classical_entries)
        _write_text_list(p_list, classical_entries)
        info.classical_yaml = rel_yaml
        info.classical_list = rel_list
        info.file_sizes[rel_yaml] = p_yaml.stat().st_size
        info.file_sizes[rel_list] = p_list.stat().st_size

    return info

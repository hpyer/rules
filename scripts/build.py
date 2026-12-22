#!/usr/bin/env python3
"""Main entry point to fetch, merge, override, optimize, compile, and document Mihomo rules."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

# Allow running directly via `python3 scripts/build.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scripts.compiler import ExportedGroupFiles, decompile_mrs_to_text, export_ruleset
from scripts.generator import current_beijing_timestamp, generate_templates, update_readme
from scripts.models import RuleSetData
from scripts.parsers import parse_content
from scripts.processor import apply_overrides, optimize_ruleset


def fetch_url(url: str, retries: int = 3, timeout: int = 30) -> bytes:
    """Fetch remote URL or local file:// / relative path with exponential backoff retries."""
    if url.startswith("file://"):
        return Path(url[7:]).read_bytes()
    if not url.startswith(("http://", "https://")):
        return Path(url).read_bytes()

    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "mihomo-rules-builder/1.0 (+https://github.com)"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < retries:
                wait = 2 ** (attempt - 1)
                print(f"  [retry {attempt}/{retries}] {url} failed ({exc}), sleeping {wait}s...", file=sys.stderr)
                time.sleep(wait)
    raise RuntimeError(f"Failed to fetch {url} after {retries} attempts: {last_err}")


def load_group_sources(
    group_name: str,
    group_cfg: dict[str, Any],
    mihomo_bin: str | None,
    strict: bool,
) -> RuleSetData:
    rs = RuleSetData(name=group_name, description=str(group_cfg.get("description", "")))
    sources = group_cfg.get("sources") or []
    succeeded = 0

    for src in sources:
        if isinstance(src, str):
            url = src
            fmt = "auto"
            allow_urls: list[str] = []
        else:
            url = str(src["url"])
            fmt = str(src.get("format", "auto"))
            allow_urls = [str(u) for u in (src.get("allow_urls") or [])]

        try:
            raw_bytes = fetch_url(url)
            if fmt.lower() in ("mrs_domain", "mrs_ipcidr"):
                if not mihomo_bin:
                    raise RuntimeError(f"Upstream {url} requires mihomo binary to decompile .mrs")
                behavior = "domain" if fmt.lower() == "mrs_domain" else "ipcidr"
                with tempfile.TemporaryDirectory() as tmpdir:
                    in_p = Path(tmpdir) / "in.mrs"
                    out_p = Path(tmpdir) / "out.txt"
                    in_p.write_bytes(raw_bytes)
                    text = decompile_mrs_to_text(mihomo_bin, behavior, in_p, out_p)
                parsed = parse_content(text, fmt="text", name=group_name)
            else:
                text = raw_bytes.decode("utf-8", errors="ignore")
                allow_texts = [fetch_url(au).decode("utf-8", errors="ignore") for au in allow_urls]
                parsed = parse_content(text, fmt=fmt, allow_contents=allow_texts, name=group_name)
            rs.merge(parsed)
            succeeded += 1
            print(
                f"  [+] {group_name} <- {url} "
                f"(+{parsed.domain_count} domains, +{parsed.ip_count} cidrs, +{len(parsed.classical_extras)} extra)"
            )
        except Exception as exc:
            print(f"  [!] {group_name} FAILED source {url}: {exc}", file=sys.stderr)
            if strict:
                raise

    if sources and succeeded == 0 and strict:
        raise RuntimeError(f"All upstream sources failed for group '{group_name}'")
    return rs


def build_all(
    config_path: Path,
    overrides_path: Path | None,
    custom_dir: Path | None,
    output_dir: Path,
    mihomo_bin: str | None = None,
    skip_mrs: bool = False,
    repo_override: str | None = None,
    branch_override: str | None = None,
    only_groups: set[str] | None = None,
    strict: bool = False,
    update_root_docs: bool = True,
) -> list[ExportedGroupFiles]:
    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(cfg, dict) or not isinstance(cfg.get("groups"), dict):
        raise ValueError(f"Invalid config file: {config_path}")

    repo = repo_override or os.environ.get("GITHUB_REPOSITORY") or str(cfg.get("repo", "hpyer/rules"))
    branch = branch_override or str(cfg.get("release_branch", "release"))
    groups_cfg: dict[str, Any] = cfg["groups"]

    # Detect mihomo binary if not explicitly provided
    if not skip_mrs and not mihomo_bin:
        mihomo_bin = shutil.which("mihomo")
        if not mihomo_bin:
            print("[warn] mihomo binary not found in PATH; .mrs compilation will be skipped.", file=sys.stderr)
            skip_mrs = True

    print(f"=== Building Mihomo rules for {repo} (release branch: {branch}) ===")
    rulesets: dict[str, RuleSetData] = {}
    for gname, gcfg in groups_cfg.items():
        if only_groups and gname not in only_groups:
            continue
        rulesets[gname] = load_group_sources(gname, gcfg or {}, mihomo_bin=mihomo_bin, strict=strict)

    print("=== Applying manual overrides ===")
    ov_stats = apply_overrides(rulesets, overrides_path=overrides_path, custom_dir=custom_dir)
    print(f"  Overrides applied: {ov_stats}")

    print("=== Optimizing & exporting rules ===")
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    exported: list[ExportedGroupFiles] = []
    for gname, rs in rulesets.items():
        optimize_ruleset(rs)
        if strict and rs.classical_count == 0:
            raise RuntimeError(f"Group '{gname}' has 0 rules after processing!")
        info = export_ruleset(rs, output_dir, mihomo_bin=mihomo_bin, skip_mrs=skip_mrs)
        exported.append(info)
        print(
            f"  [ok] {gname}: {info.domain_count} domains, "
            f"{info.ip_count} cidrs, {info.classical_count} classical"
        )

    updated_at = current_beijing_timestamp()
    template_dirs = [output_dir / "templates"]
    if update_root_docs:
        template_dirs.append(ROOT_DIR / "templates")
    generate_templates(exported, template_dirs, repo=repo, branch=branch, updated_at=updated_at)

    # Update root README.md and write a copy into dist/README.md for release branch
    if update_root_docs:
        update_readme(ROOT_DIR / "README.md", exported, repo=repo, branch=branch, updated_at=updated_at)
        shutil.copy2(ROOT_DIR / "README.md", output_dir / "README.md")
    else:
        update_readme(output_dir / "README.md", exported, repo=repo, branch=branch, updated_at=updated_at)

    license_src = ROOT_DIR / "LICENSE"
    if license_src.is_file():
        shutil.copy2(license_src, output_dir / "LICENSE")

    print(f"=== Done! Exported {len(exported)} groups to {output_dir} ===")
    return exported


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Mihomo rule sets from multiple upstream sources.")
    parser.add_argument("--config", type=Path, default=ROOT_DIR / "config" / "groups.yaml")
    parser.add_argument("--overrides", type=Path, default=ROOT_DIR / "config" / "overrides.yaml")
    parser.add_argument("--custom-dir", type=Path, default=ROOT_DIR / "custom")
    parser.add_argument("--output", type=Path, default=ROOT_DIR / "dist")
    parser.add_argument("--mihomo-bin", type=str, default=None, help="Path to mihomo binary")
    parser.add_argument("--skip-mrs", action="store_true", help="Skip compiling .mrs binary files")
    parser.add_argument("--repo", type=str, default=None, help="GitHub owner/repo for generated links")
    parser.add_argument("--branch", type=str, default=None, help="Release branch name for generated links")
    parser.add_argument("--groups", type=str, default=None, help="Comma-separated subset of groups to build")
    parser.add_argument("--strict", action="store_true", help="Fail immediately if any source fails or group is empty")
    parser.add_argument("--no-update-docs", action="store_true", help="Do not modify root README.md and templates/")
    args = parser.parse_args()

    only_groups = {g.strip() for g in args.groups.split(",") if g.strip()} if args.groups else None

    build_all(
        config_path=args.config,
        overrides_path=args.overrides,
        custom_dir=args.custom_dir,
        output_dir=args.output,
        mihomo_bin=args.mihomo_bin,
        skip_mrs=args.skip_mrs,
        repo_override=args.repo,
        branch_override=args.branch,
        only_groups=only_groups,
        strict=args.strict,
        update_root_docs=not args.no_update_docs,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

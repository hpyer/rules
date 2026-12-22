"""Generate multi-mirror Mihomo rule-provider YAML templates and README rule index."""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
from pathlib import Path

from .compiler import ExportedGroupFiles

RULES_START_MARKER = "<!-- RULES_TABLE_START -->"
RULES_END_MARKER = "<!-- RULES_TABLE_END -->"

# jsDelivr soft warning threshold (20 MB)
JSDELIVR_WARN_BYTES = 20 * 1024 * 1024


def make_url(repo: str, branch: str, rel_path: str, mirror: str) -> str:
    raw = f"https://raw.githubusercontent.com/{repo}/{branch}/{rel_path}"
    if mirror == "github":
        return raw
    if mirror == "ghfast":
        return f"https://ghfast.top/{raw}"
    if mirror == "jsdelivr":
        return f"https://cdn.jsdelivr.net/gh/{repo}@{branch}/{rel_path}"
    raise ValueError(f"Unknown mirror: {mirror}")


def _render_provider_template(
    exported: list[ExportedGroupFiles],
    repo: str,
    branch: str,
    mirror: str,
    updated_at: str,
) -> str:
    mirror_titles = {
        "github": "GitHub Raw 原始直链",
        "ghfast": "ghfast.top 加速链接",
        "jsdelivr": "jsDelivr CDN 加速链接",
    }
    lines = [
        f"# Mihomo rule-providers 模板 ({mirror_titles[mirror]})",
        f"# 仓库: https://github.com/{repo} (分支: {branch})",
        f"# 更新时间: {updated_at}",
        "# 说明: 默认优先使用体积小、性能高的 .mrs 二进制规则；如需改用 yaml/list 或 classical，请参考 README 链接表。",
        "",
        "x-provider-domain: &provider-domain",
        "  type: http",
        "  behavior: domain",
        "  format: mrs",
        "  interval: 86400",
        "",
        "x-provider-ipcidr: &provider-ipcidr",
        "  type: http",
        "  behavior: ipcidr",
        "  format: mrs",
        "  interval: 86400",
        "",
        "x-provider-classical: &provider-classical",
        "  type: http",
        "  behavior: classical",
        "  format: yaml",
        "  interval: 86400",
        "",
        "rule-providers:",
    ]

    for g in exported:
        if g.domain_yaml:
            # Prefer .mrs URL even when local run skipped mrs (CI always builds .mrs)
            mrs_rel = g.domain_mrs or f"mihomo/domain/{g.name}.mrs"
            url = make_url(repo, branch, mrs_rel, mirror)
            lines.extend(
                [
                    f"  {g.name}:",
                    "    <<: *provider-domain",
                    f"    url: \"{url}\"",
                    f"    path: ./ruleset/{g.name}.mrs",
                ]
            )
        if g.ipcidr_yaml:
            mrs_rel = g.ipcidr_mrs or f"mihomo/ipcidr/{g.name}.mrs"
            url = make_url(repo, branch, mrs_rel, mirror)
            lines.extend(
                [
                    f"  {g.name}-IP:",
                    "    <<: *provider-ipcidr",
                    f"    url: \"{url}\"",
                    f"    path: ./ruleset/{g.name}-IP.mrs",
                ]
            )

    lines.append("")
    return "\n".join(lines)


def generate_templates(
    exported: list[ExportedGroupFiles],
    output_dirs: list[Path],
    repo: str,
    branch: str,
    updated_at: str,
) -> list[Path]:
    """Write providers-{github,ghfast,jsdelivr}.yaml to each directory in output_dirs."""
    written: list[Path] = []
    for mirror in ("github", "ghfast", "jsdelivr"):
        content = _render_provider_template(exported, repo, branch, mirror, updated_at)
        for d in output_dirs:
            d.mkdir(parents=True, exist_ok=True)
            p = d / f"providers-{mirror}.yaml"
            p.write_text(content, encoding="utf-8", newline="\n")
            written.append(p)
    return written


def _fmt_links(repo: str, branch: str, rel_path: str | None, sizes: dict[str, int] | None = None) -> str:
    if not rel_path:
        return "-"
    gh = make_url(repo, branch, rel_path, "github")
    gf = make_url(repo, branch, rel_path, "ghfast")
    js = make_url(repo, branch, rel_path, "jsdelivr")
    warn = ""
    if sizes and sizes.get(rel_path, 0) > JSDELIVR_WARN_BYTES:
        warn = " ⚠️"
    return f"[GH]({gh}) / [GF]({gf}) / [JS]({js}){warn}"


def render_rules_table(
    exported: list[ExportedGroupFiles],
    repo: str,
    branch: str,
    updated_at: str,
) -> str:
    lines = [
        f"> 最后更新：`{updated_at}` | 发布分支：`{branch}`",
        ">",
        "> 链接缩写说明：**GH** = GitHub Raw，**GF** = `ghfast.top` 加速，**JS** = jsDelivr CDN（标注 ⚠️ 表示文件较大，建议改用 `.mrs` 格式）。",
        "",
        "### 一键引用模板（`rule-providers`）",
        "",
        "| 通道 | 模板文件直链 |",
        "| :--- | :--- |",
        f"| GitHub Raw | [`providers-github.yaml`]({make_url(repo, branch, 'templates/providers-github.yaml', 'github')}) |",
        f"| ghfast.top | [`providers-ghfast.yaml`]({make_url(repo, branch, 'templates/providers-ghfast.yaml', 'ghfast')}) |",
        f"| jsDelivr | [`providers-jsdelivr.yaml`]({make_url(repo, branch, 'templates/providers-jsdelivr.yaml', 'jsdelivr')}) |",
        "",
        "### 规则集索引",
        "",
        "| 分组 | 说明 | 条目数 (域名/IP/经典) | Domain (`mrs`) | Domain (`yaml` / `list`) | IP-CIDR (`mrs`) | Classical (`yaml` / `list`) |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
    ]

    for g in exported:
        sizes = g.file_sizes or {}
        counts = f"{g.domain_count} / {g.ip_count} / {g.classical_count}"
        dom_mrs_path = g.domain_mrs or (f"mihomo/domain/{g.name}.mrs" if g.domain_yaml else None)
        ip_mrs_path = g.ipcidr_mrs or (f"mihomo/ipcidr/{g.name}.mrs" if g.ipcidr_yaml else None)

        dom_mrs = _fmt_links(repo, branch, dom_mrs_path, sizes)
        if g.domain_yaml and g.domain_list:
            dom_txt = (
                f"yaml: {_fmt_links(repo, branch, g.domain_yaml, sizes)}<br>"
                f"list: {_fmt_links(repo, branch, g.domain_list, sizes)}"
            )
        else:
            dom_txt = "-"

        ip_mrs = _fmt_links(repo, branch, ip_mrs_path, sizes)

        if g.classical_yaml and g.classical_list:
            cls_txt = (
                f"yaml: {_fmt_links(repo, branch, g.classical_yaml, sizes)}<br>"
                f"list: {_fmt_links(repo, branch, g.classical_list, sizes)}"
            )
        else:
            cls_txt = "-"

        lines.append(
            f"| **{g.name}** | {g.description} | {counts} | {dom_mrs} | {dom_txt} | {ip_mrs} | {cls_txt} |"
        )

    return "\n".join(lines)


def update_readme(
    readme_path: Path,
    exported: list[ExportedGroupFiles],
    repo: str,
    branch: str,
    updated_at: str,
) -> None:
    """Replace the marked section in README.md with the generated rules table."""
    table = render_rules_table(exported, repo, branch, updated_at)
    block = f"{RULES_START_MARKER}\n{table}\n{RULES_END_MARKER}"

    if readme_path.is_file():
        original = readme_path.read_text(encoding="utf-8")
        if RULES_START_MARKER in original and RULES_END_MARKER in original:
            start_idx = original.index(RULES_START_MARKER)
            end_idx = original.index(RULES_END_MARKER) + len(RULES_END_MARKER)
            updated = original[:start_idx] + block + original[end_idx:]
            readme_path.write_text(updated, encoding="utf-8", newline="\n")
            return

    readme_path.write_text(f"# Mihomo Rules\n\n{block}\n", encoding="utf-8", newline="\n")


def current_beijing_timestamp() -> str:
    tz_cn = timezone(timedelta(hours=8))
    return datetime.now(tz_cn).strftime("%Y-%m-%d %H:%M:%S CST")

"""Generate multi-mirror Mihomo rule-provider YAML templates and README rule index."""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
from pathlib import Path

from .compiler import ExportedGroupFiles

RULES_START_MARKER = "<!-- RULES_TABLE_START -->"
RULES_END_MARKER = "<!-- RULES_TABLE_END -->"

# jsDelivr soft warning threshold (20 MB)
JSDELIVR_WARN_BYTES = 20 * 1024 * 1024


def make_github_blob_url(repo: str, branch: str, rel_path: str) -> str:
    return f"https://github.com/{repo}/blob/{branch}/{rel_path}"


def make_url(repo: str, branch: str, rel_path: str, mirror: str) -> str:
    raw = f"https://raw.githubusercontent.com/{repo}/{branch}/{rel_path}"
    if mirror == "github":
        return raw
    if mirror == "ghproxy":
        return f"https://ghproxy.io/{raw}"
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
        "ghproxy": "ghproxy.io 加速链接",
        "jsdelivr": "jsDelivr CDN 加速链接",
    }
    lines = [
        f"# Mihomo rule-providers 模板 ({mirror_titles[mirror]})",
        f"# 仓库: https://github.com/{repo} (分支: {branch})",
        f"# 更新时间: {updated_at}",
        "# 说明: 默认优先使用体积小、性能高的 .mrs 二进制规则；如需改用 yaml/list 或 classical，请参考 README 链接表。",
        "",
        "rule-domain: &rule-domain",
        "  type: http",
        "  behavior: domain",
        "  format: mrs",
        "  interval: 86400",
        "rule-ipcidr: &rule-ipcidr",
        "  type: http",
        "  behavior: ipcidr",
        "  format: mrs",
        "  interval: 86400",
        "rule-classical: &rule-classical",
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
                    "    <<: *rule-domain",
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
                    "    <<: *rule-ipcidr",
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
    """Write providers-{github,ghproxy,jsdelivr}.yaml to each directory in output_dirs."""
    written: list[Path] = []
    for mirror in ("github", "ghproxy", "jsdelivr"):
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
    gp = make_url(repo, branch, rel_path, "ghproxy")
    js = make_url(repo, branch, rel_path, "jsdelivr")
    warn = ""
    if sizes and sizes.get(rel_path, 0) > JSDELIVR_WARN_BYTES:
        warn = " ⚠️"
    return f"[GH]({gh}) / [GP]({gp}) / [JS]({js}){warn}"


def render_rules_table(
    exported: list[ExportedGroupFiles],
    repo: str,
    branch: str,
    updated_at: str,
) -> str:
    lines = [
        f"> 最后更新：`{updated_at}` | 发布分支：`{branch}`",
        ">",
        "> 链接缩写说明：**GH** = GitHub Raw，**GP** = `ghproxy.io` 加速，**JS** = jsDelivr CDN（标注 ⚠️ 表示文件较大，建议改用 `.mrs` 格式）。",
        "",
        "### 一键引用模板（`rule-providers`）",
        "",
        "| 通道 | 模板文件 |",
        "| :--- | :--- |",
        f"| GitHub Raw | [`providers-github.yaml`]({make_github_blob_url(repo, branch, 'templates/providers-github.yaml')}) |",
        f"| ghproxy.io | [`providers-ghproxy.yaml`]({make_github_blob_url(repo, branch, 'templates/providers-ghproxy.yaml')}) |",
        f"| jsDelivr | [`providers-jsdelivr.yaml`]({make_github_blob_url(repo, branch, 'templates/providers-jsdelivr.yaml')}) |",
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


def write_release_readme(
    readme_path: Path,
    exported: list[ExportedGroupFiles],
    repo: str,
    branch: str,
    updated_at: str,
) -> None:
    """Write a concise README specifically for the orphan release branch."""
    table = render_rules_table(exported, repo, branch, updated_at)
    content = "\n".join(
        [
            "# Mihomo Rules (`release`)",
            "",
            f"本分支由 GitHub Actions 自动构建并强推，仅存放 Mihomo 规则产物。源码、分组配置与手动微调请查看 [`main` 分支](https://github.com/{repo}/tree/main)。",
            "",
            "## 目录说明",
            "",
            "- `mihomo/domain/`：`domain` 行为规则（`.mrs` / `.yaml` / `.list`）",
            "- `mihomo/ipcidr/`：`ipcidr` 行为规则（`.mrs` / `.yaml` / `.list`）",
            "- `mihomo/classical/`：`classical` 行为规则（`.yaml` / `.list`）",
            "- `templates/`：三通道 `rule-providers` 模板（GitHub Raw / `ghproxy.io` / jsDelivr）",
            "",
            "## 规则列表与加速链接",
            "",
            table,
            "",
            "## License",
            "",
            "[MIT License](LICENSE)（各上游规则集版权归原项目所有）。",
            "",
        ]
    )
    readme_path.write_text(content, encoding="utf-8", newline="\n")


def current_beijing_timestamp() -> str:
    tz_cn = timezone(timedelta(hours=8))
    return datetime.now(tz_cn).strftime("%Y-%m-%d %H:%M:%S CST")

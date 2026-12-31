"""Unit tests for the Mihomo rules pipeline."""

from __future__ import annotations

import ipaddress
import tempfile
import unittest
from pathlib import Path

import yaml

from scripts.build import build_all
from scripts.compiler import (
    build_classical_entries,
    build_domain_entries,
    build_ipcidr_entries,
    export_ruleset,
)
from scripts.generator import make_url
from scripts.models import RuleSetData
from scripts.parsers import parse_adguard_dns, parse_clash_yaml, parse_content
from scripts.processor import apply_overrides, optimize_ruleset


class TestParsers(unittest.TestCase):
    def test_adguard_dns_and_allowlist(self) -> None:
        blocklist = """
        ! Title: GOODBYEADS
        ||ads.example.com^
        ||tracker.example.org^$important
        ||page-only.example.net^$third-party,script
        |exact.ad.test^
        0.0.0.0 hosts-ad.example.com
        example.com##.ad-banner
        ||path-ad.example.com/banner.js^
        ||allowed.example.com^
        ||sub.allowed.example.com^
        """
        allowlist = """
        @@||allowed.example.com^
        """
        rs = parse_adguard_dns(blocklist, allow_contents=[allowlist], name="AdBlock")
        self.assertIn("ads.example.com", rs.suffix_domains)
        self.assertIn("tracker.example.org", rs.suffix_domains)
        self.assertIn("exact.ad.test", rs.exact_domains)
        self.assertIn("hosts-ad.example.com", rs.exact_domains)
        # Filtered out: page-scoped modifier, cosmetic rule, path rule, allowlisted domain & subdomain
        self.assertNotIn("page-only.example.net", rs.suffix_domains)
        self.assertNotIn("path-ad.example.com", rs.suffix_domains)
        self.assertNotIn("allowed.example.com", rs.suffix_domains)
        self.assertNotIn("sub.allowed.example.com", rs.suffix_domains)

    def test_clash_yaml_and_classical_mixed(self) -> None:
        content = """
        payload:
          - DOMAIN-SUFFIX,github.com
          - DOMAIN,api.github.com
          - DOMAIN-KEYWORD,copilot
          - IP-CIDR,140.82.112.0/20,no-resolve
          - IP-CIDR6,2606:50c0:8000::/48,no-resolve
          - '+.githubusercontent.com'
          - HOST-SUFFIX,qx.example.com,PROXY
        """
        rs = parse_clash_yaml(content, name="GitHub")
        self.assertIn("github.com", rs.suffix_domains)
        self.assertIn("githubusercontent.com", rs.suffix_domains)
        self.assertIn("qx.example.com", rs.suffix_domains)
        self.assertIn("api.github.com", rs.exact_domains)
        self.assertIn("DOMAIN-KEYWORD,copilot", rs.classical_extras)
        self.assertIn(ipaddress.ip_network("140.82.112.0/20"), rs.ipv4_cidrs)
        self.assertIn(ipaddress.ip_network("2606:50c0:8000::/48"), rs.ipv6_cidrs)

    def test_auto_format_detection(self) -> None:
        rs = parse_content("||ad.test^\n", fmt="auto")
        self.assertIn("ad.test", rs.suffix_domains)


class TestOverridesAndOptimizer(unittest.TestCase):
    def test_overrides_move_remove_add_and_custom_dir(self) -> None:
        ms = RuleSetData(
            name="Microsoft",
            suffix_domains={"microsoft.com", "github.com", "sub.github.com"},
            exact_domains={"api.github.com", "remove-me.ms.com"},
        )
        gh = RuleSetData(name="GitHub", suffix_domains={"gist.github.com"})
        ad = RuleSetData(name="AdBlock", suffix_domains={"false-positive.com", "a.false-positive.com", "bad.ad"})
        groups = {"Microsoft": ms, "GitHub": gh, "AdBlock": ad}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ov = root / "overrides.yaml"
            ov.write_text(
                yaml.safe_dump(
                    {
                        "global_remove": [{"rule": "DOMAIN,remove-me.ms.com"}],
                        "move": [
                            {
                                "rule": "DOMAIN-SUFFIX,github.com",
                                "from": ["Microsoft"],
                                "to": "GitHub",
                                "include_subdomains": True,
                            }
                        ],
                        "remove": {
                            "AdBlock": [{"rule": "DOMAIN-SUFFIX,false-positive.com", "include_subdomains": True}]
                        },
                        "add": {"GitHub": ["DOMAIN-SUFFIX,github.io"]},
                    }
                ),
                encoding="utf-8",
            )
            custom = root / "custom"
            (custom / "add").mkdir(parents=True)
            (custom / "add" / "GitHub.list").write_text("DOMAIN,custom.github.test\n", encoding="utf-8")

            stats = apply_overrides(groups, overrides_path=ov, custom_dir=custom)
            self.assertEqual(stats["global_removed"], 1)
            self.assertEqual(stats["moved"], 1)
            self.assertGreaterEqual(stats["removed"], 2)
            self.assertEqual(stats["added"], 2)

            # Microsoft should no longer have any github.com domains
            self.assertNotIn("github.com", ms.suffix_domains)
            self.assertNotIn("sub.github.com", ms.suffix_domains)
            self.assertNotIn("api.github.com", ms.exact_domains)
            self.assertNotIn("remove-me.ms.com", ms.exact_domains)
            self.assertIn("microsoft.com", ms.suffix_domains)

            # GitHub should have moved + added + custom rules
            self.assertIn("github.com", gh.suffix_domains)
            self.assertIn("github.io", gh.suffix_domains)
            self.assertIn("custom.github.test", gh.exact_domains)

            # AdBlock false positive and its subdomain removed
            self.assertNotIn("false-positive.com", ad.suffix_domains)
            self.assertNotIn("a.false-positive.com", ad.suffix_domains)
            self.assertIn("bad.ad", ad.suffix_domains)

    def test_optimizer_prunes_subdomains_and_collapses_cidrs(self) -> None:
        rs = RuleSetData(
            name="Test",
            suffix_domains={"google.com", "mail.google.com", "a.b.google.com"},
            exact_domains={"google.com", "www.google.com", "keep.example.com"},
            ipv4_cidrs={
                ipaddress.ip_network("192.0.2.0/25"),
                ipaddress.ip_network("192.0.2.128/25"),
                ipaddress.ip_network("192.0.2.10/32"),
            },
        )
        optimize_ruleset(rs)
        self.assertEqual(rs.suffix_domains, {"google.com"})
        self.assertEqual(rs.exact_domains, {"keep.example.com"})
        self.assertEqual(rs.ipv4_cidrs, {ipaddress.ip_network("192.0.2.0/24")})


class TestExportAndEndToEnd(unittest.TestCase):
    def test_export_and_mirrors(self) -> None:
        self.assertEqual(
            make_url("hpyer/rules", "release", "mihomo/domain/AdBlock.mrs", "github"),
            "https://raw.githubusercontent.com/hpyer/rules/release/mihomo/domain/AdBlock.mrs",
        )
        self.assertEqual(
            make_url("hpyer/rules", "release", "mihomo/domain/AdBlock.mrs", "ghproxy"),
            "https://ghproxy.io/https://raw.githubusercontent.com/hpyer/rules/release/mihomo/domain/AdBlock.mrs",
        )
        self.assertEqual(
            make_url("hpyer/rules", "release", "mihomo/domain/AdBlock.mrs", "jsdelivr"),
            "https://cdn.jsdelivr.net/gh/hpyer/rules@release/mihomo/domain/AdBlock.mrs",
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_ad = root / "dns.txt"
            src_ad.write_text("||ad.test^\n||keep.test^\n", encoding="utf-8")
            src_allow = root / "allow.txt"
            src_allow.write_text("@@||keep.test^\n", encoding="utf-8")

            cfg = root / "groups.yaml"
            cfg.write_text(
                yaml.safe_dump(
                    {
                        "repo": "hpyer/rules",
                        "release_branch": "release",
                        "groups": {
                            "AdBlock": {
                                "description": "Test Ads",
                                "sources": [
                                    {
                                        "url": f"file://{src_ad}",
                                        "format": "adguard_dns",
                                        "allow_urls": [f"file://{src_allow}"],
                                    }
                                ],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            out = root / "dist"
            exported = build_all(
                config_path=cfg,
                overrides_path=None,
                custom_dir=None,
                output_dir=out,
                skip_mrs=True,
                strict=True,
                update_root_docs=False,
            )
            self.assertEqual(len(exported), 1)
            self.assertTrue((out / "mihomo/domain/AdBlock.yaml").is_file())
            self.assertTrue((out / "mihomo/domain/AdBlock.list").is_file())
            self.assertTrue((out / "mihomo/classical/AdBlock.yaml").is_file())
            self.assertTrue((out / "mihomo/classical/AdBlock.list").is_file())
            self.assertTrue((out / "templates/providers-github.yaml").is_file())
            self.assertTrue((out / "templates/providers-ghproxy.yaml").is_file())
            self.assertTrue((out / "templates/providers-jsdelivr.yaml").is_file())
            self.assertTrue((out / "README.md").is_file())
            rel_readme = (out / "README.md").read_text(encoding="utf-8")
            self.assertIn("# Mihomo Rules (`release`)", rel_readme)
            self.assertIn("https://github.com/hpyer/rules/tree/main", rel_readme)
            self.assertIn(
                "[`providers-github.yaml`](https://github.com/hpyer/rules/blob/release/templates/providers-github.yaml)",
                rel_readme,
            )
            self.assertIn(
                "[`providers-ghproxy.yaml`](https://github.com/hpyer/rules/blob/release/templates/providers-ghproxy.yaml)",
                rel_readme,
            )
            self.assertIn(
                "[`providers-jsdelivr.yaml`](https://github.com/hpyer/rules/blob/release/templates/providers-jsdelivr.yaml)",
                rel_readme,
            )
            self.assertNotIn("pip install -r requirements.txt", rel_readme)

            # Validate YAML syntax of exported domain yaml and provider templates
            dom_yaml = yaml.safe_load((out / "mihomo/domain/AdBlock.yaml").read_text(encoding="utf-8"))
            self.assertEqual(dom_yaml["payload"], ["+.ad.test"])
            tpl_text = (out / "templates/providers-ghproxy.yaml").read_text(encoding="utf-8")
            self.assertIn("rule-domain: &rule-domain", tpl_text)
            self.assertIn("<<: *rule-domain", tpl_text)
            tpl_yaml = yaml.safe_load(tpl_text)
            self.assertIn("AdBlock", tpl_yaml["rule-providers"])
            self.assertEqual(
                tpl_yaml["rule-providers"]["AdBlock"]["url"],
                "https://ghproxy.io/https://raw.githubusercontent.com/hpyer/rules/release/mihomo/domain/AdBlock.mrs",
            )


if __name__ == "__main__":
    unittest.main()

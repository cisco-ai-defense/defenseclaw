"""Keep per-user scan examples from misleading managed-host readers."""

from pathlib import Path
import unittest


GUIDES = Path(__file__).resolve().parents[1] / "content/docs/scanning"


class ManagedScanGuideTest(unittest.TestCase):
    def test_skill_guide_gives_managed_route_before_per_user_steps(self):
        # The managed Linux and macOS packages install the scanners, so the
        # guide gives the administrator's managed-gateway scan.
        page = (GUIDES / "skill-scanner.mdx").read_text()
        before_steps = page.split("### Managed computers", 1)[1].split("\n## ", 1)[0]
        self.assertIn("managed Linux and macOS", before_steps)
        self.assertIn("sudo /opt/defenseclaw/bin/defenseclaw-gateway scan skill /path/to/skill", before_steps)
        self.assertIn("sudo /opt/cisco/defenseclaw/bin/defenseclaw-gateway scan skill /path/to/skill", before_steps)
        self.assertIn("from a folder outside home folders", before_steps)
        self.assertIn("The folder must also be outside temporary folders", before_steps)
        self.assertIn("support-matrix#managed-linux-and-macos-scans", before_steps)

    def test_mcp_guide_gives_managed_route_before_per_user_steps(self):
        page = (GUIDES / "mcp-scanner.mdx").read_text()
        before_steps = page.split("### Managed computers", 1)[1].split("\n## ", 1)[0]
        self.assertIn("managed Linux and macOS", before_steps)
        self.assertIn("sudo /opt/defenseclaw/bin/defenseclaw-gateway scan mcp URL", before_steps)
        self.assertIn("sudo /opt/cisco/defenseclaw/bin/defenseclaw-gateway scan mcp URL", before_steps)
        self.assertNotIn("install watcher scans it", before_steps)
        self.assertIn("Users add servers through the connector", before_steps)
        self.assertIn("support-matrix#managed-linux-and-macos-scans", before_steps)

    def test_known_limits_names_the_managed_unix_scanner_limit(self):
        limits = (GUIDES.parent / "support-matrix.mdx").read_text()
        section = limits.split("## Managed Linux and macOS scans", 1)[1].split("\n## ", 1)[0]
        self.assertIn("install the skill, MCP and plugin scanners", section)
        self.assertIn("cannot read home folders (on Linux `/home` and `/root`; on macOS `/Users` and `/var/root`)", section)
        # GAP-2548: only the Linux unit has a private /tmp; managed macOS scans /tmp.
        self.assertIn("on Linux, temporary folders (`/tmp`, `/var/tmp` and `/run/user`)", section)
        self.assertIn("On macOS a folder in `/tmp` is scanned.", section)
        self.assertIn("has no scanners", section)

    def test_managed_windows_reference_distinguishes_unfinished_mcp_scan(self):
        reference = (GUIDES.parent / "enterprise/managed-scanning.mdx").read_text()
        row = next(
            line for line in reference.splitlines() if line.startswith("| MCP scan that did not finish")
        )
        self.assertIn("`scanners.mcp_scanner.unverified_server: warn`", row)
        self.assertIn("`block` refuses and disables it", row)


if __name__ == "__main__":
    unittest.main()

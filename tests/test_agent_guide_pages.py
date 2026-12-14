"""Check the exact static tree that the GitHub Pages build publishes."""

import json
import shutil
import subprocess
from unittest import SkipTest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
PAGES = ROOT / "docs" / "pages"
BASE = "https://safal207.github.io/Causal-Memory-Layer/"
GUIDE = urljoin(BASE, "agents/")


class Page(HTMLParser):
    def __init__(self, filename):
        super().__init__()
        self.tags = []
        self.feed(filename.read_text(encoding="utf-8"))

    def handle_starttag(self, name, attributes):
        self.tags.append((name, dict(attributes)))

    def values(self, name, attribute):
        return [
            attrs[attribute]
            for tag, attrs in self.tags
            if tag == name and attribute in attrs
        ]


def test_static_discovery_and_optional_poll():
    home = Page(PAGES / "index.html")
    guide = Page(PAGES / "agents" / "index.html")
    assert GUIDE in {urljoin(BASE, href) for href in home.values("a", "href")}
    assert {"agents/#quickstart", "agents/manifest.json"} <= set(home.values("a", "href"))
    assert [attrs["href"] for tag, attrs in guide.tags
            if tag == "link" and attrs.get("rel") == "canonical"] == [GUIDE]
    assert {"quickstart", "evidence", "scope", "check-in"} <= set(
        guide.values("section", "id")
    )
    assert {"./manifest.json", "../llms.txt"} <= set(guide.values("a", "href"))
    assert "./poll.js" in guide.values("script", "src")
    assert guide.values("button", "type") == ["button"]
    assert any(tag == "p" and attrs.get("id") == "count-status"
               and attrs.get("role") == "status" for tag, attrs in guide.tags)
    assert (PAGES / "agents" / "index.html").stat().st_size < 24_000
    assert (PAGES / "agents" / "poll.js").stat().st_size < 8_000


def test_machine_readable_files_agree_with_public_urls():
    manifest = json.loads((PAGES / "agents" / "manifest.json").read_text(encoding="utf-8"))
    index = (PAGES / "llms.txt").read_text(encoding="utf-8")
    sitemap = ElementTree.parse(PAGES / "sitemap.xml")
    assert manifest["documentation"] == GUIDE
    assert manifest["text_index"] == urljoin(BASE, "llms.txt")
    assert manifest["hosted_api"] is None
    assert not manifest["optional_check_in"]["identity_verification"]
    assert GUIDE in index and urljoin(GUIDE, "manifest.json") in index
    assert manifest["quickstart"] == GUIDE + "#quickstart"
    guide = Page(PAGES / "agents" / "index.html")
    cases = manifest["use_cases"]
    assert len(cases) == 3
    assert all(case["url"] in index for case in cases)
    assert {case["url"].split("#")[1] for case in cases} <= set(guide.values("h3", "id"))
    assert {node.text for node in sitemap.findall(".//{*}loc")} >= {BASE, GUIDE}


def test_poll_runtime_matrix():
    if not shutil.which("node"):
        raise SkipTest("Node.js 18+ required for poll runtime matrix")
    subprocess.run(
        ["node", "--test", "tests/agent_guide_poll.test.cjs"],
        cwd=ROOT, timeout=30, check=True,
    )

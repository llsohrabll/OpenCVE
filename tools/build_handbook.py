"""Build the portable, searchable handbook from Markdown with markdown-it-py 4.0.0."""
from collections import Counter
import html
from pathlib import Path
import re
import struct
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt


ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
SOURCE = "https://github.com/llsohrabll/OpenCVE/blob/main/"
PAGES = {
    "README": "Start here",
    "installation": "Install & upgrade",
    "research": "Explore CVEs",
    "workspace": "Accounts & projects",
    "triage": "Inventory & triage",
    "selection-ai": "Selection & AI",
    "notifications": "Notifications",
    "reports": "Analytics & reports",
    "operations": "Health & recovery",
    "api": "API cookbook",
    "routes": "Page directory",
    "verification": "Verification",
}
md = MarkdownIt("commonmark", {"html": False}).enable("table").enable("strikethrough")


def slug(text):
    return re.sub(r"[^\w -]", "", text.lower()).replace(" ", "-")


def build():
    ids = set(PAGES)
    fragments = set()
    images = set()
    nav, chapters = [], []
    for number, (page, label) in enumerate(PAGES.items()):
        nav.append(f'<a href="#{page}"><small>{number:02}</small>{html.escape(label)}</a>')
        tokens = md.parse((DOCS / f"{page}.md").read_text(encoding="utf-8"))
        counts = Counter()
        for i, token in enumerate(tokens):
            if token.type == "heading_open":
                title = "".join(t.content for t in tokens[i + 1].children if t.type in ("text", "code_inline"))
                key = slug(title)
                suffix = f"-{counts[key]}" if counts[key] else ""
                counts[key] += 1
                anchor = f"{page}--{key}{suffix}"
                if anchor in ids:
                    raise ValueError(f"Duplicate heading {anchor}")
                token.attrSet("id", anchor)
                ids.add(anchor)
            for child in token.children or ():
                if child.type not in ("image", "link_open"):
                    continue
                image = child.type == "image"
                attr = "src" if image else "href"
                href = child.attrGet(attr)
                url = urlsplit(href)
                if url.scheme:
                    if image or url.scheme not in ("https", "http", "mailto"):
                        raise ValueError(href)
                    continue
                name = unquote(url.path)
                target = (DOCS / name).resolve()
                if not target.is_relative_to(ROOT) or (name and name != "index.html" and not target.exists()):
                    raise ValueError(f"{page}: Missing {href}")
                if image:
                    images.add(target)
                    with target.open("rb") as source:
                        width, height = struct.unpack(">II", source.read(24)[16:24])
                    child.attrSet("width", str(width))
                    child.attrSet("height", str(height))
                    child.attrSet("loading", "lazy")
                    child.attrSet("decoding", "async")
                elif not name or (target.parent == DOCS and target.stem in PAGES and target.suffix == ".md"):
                    other = target.stem if name else page
                    anchor = other + ("--" + unquote(url.fragment) if url.fragment else "")
                    fragments.add(anchor)
                    child.attrSet(attr, "#" + anchor)
                elif name.startswith("../"):
                    child.attrSet(attr, SOURCE + href[3:])
        body = md.renderer.render(tokens, md.options, {})
        body = body.replace("<table>", '<div class="scroll"><table>').replace("</table>", "</table></div>")
        body = re.sub(r'<p>(<img src="([^"]+)"[^>]*>)</p>',
                      r'<p class="shot"><a href="\2" target="_blank" rel="noopener">\1</a></p>', body)
        chapters.append(f'<article id="{page}">{body}</article>')
    if fragments - ids:
        raise ValueError(f"Broken anchors: {sorted(fragments - ids)}")
    if images != set((DOCS / "images").glob("*.png")):
        raise ValueError("Check image list against the Markdown sources")
    layout = (ROOT / "tools/handbook.html").read_text(encoding="utf-8")
    page = layout.replace("<!--NAV-->", "\n".join(nav)).replace("<!--PAGES-->", "\n".join(chapters))
    (DOCS / "index.html").write_bytes(page.encode())
    print(f"{len(PAGES)} chapters, {len(ids) - len(PAGES)} headings, {len(images)} screenshots, links OK")


if __name__ == "__main__":
    build()

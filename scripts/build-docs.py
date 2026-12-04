#!/usr/bin/env python3
"""Mobile-ReverseSkill docs — tiny static generator (GitBook-style).

Renders docs/**/*.md into a self-contained static site using docs-theme/base.html.
No MkDocs / no framework. Usage:

    python3 scripts/build-docs.py [--out site] [--base-url /Mobile-ReverseSkill/]
"""
from __future__ import annotations
import argparse, json, re, shutil, sys
from pathlib import Path

import markdown
from pygments.formatters import HtmlFormatter

REPO = "https://github.com/alvinhayy/Mobile-ReverseSkill"

# ------------------------------------------------------------------ navigation
# (label, target) where target is a md path under docs/, or a list of children.
NAV = [
    ("Home", "index.md"),
    ("Getting started", [
        ("Workflow & MASTG", "WORKFLOW.md"),
        ("Tooling matrix", "TOOLING.md"),
        ("Roadmap", "ROADMAP.md"),
    ]),
    ("Commands", "commands.md"),
    ("Skills", "skills.md"),
    ("Static analysis", [
        ("Flutter", "flutter.md"),
        ("React Native", "react-native.md"),
        ("iOS reversing", "ios-reversing.md"),
        ("iOS — no jailbreak", "ios-nojailbreak.md"),
    ]),
    ("Dynamic", [
        ("Lab & MCP setup", "MCP-SETUP.md"),
        ("Frida & Objection", "frida-objection.md"),
        ("Bypass reference", "bypass-reference.md"),
        ("Figma-scoped analysis", "figma-scoped-analysis.md"),
    ]),
    ("Attack surface", [
        ("Attack surface & loot", "attack-surface.md"),
        ("Commercial protectors", "commercial-protectors.md"),
    ]),
    ("Vuln classes", [
        ("Android", "vuln-classes-android.md"),
        ("iOS", "vuln-classes-ios.md"),
    ]),
    ("Research archive", "research/mobile-pentesting/README.md"),
]

FM_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)
H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
TAG_RE = re.compile(r"<[^>]+>")
MDLINK_RE = re.compile(r'href="([^"#?]+?)\.md(#[^"]*)?"')


def md_to_html(path: str):  # -> (title, html, toc_tokens, plaintext)
    raw = (Path("docs") / path).read_text(encoding="utf-8")
    title = None
    m = FM_RE.match(raw)
    if m:
        for line in m.group(1).splitlines():
            if line.strip().lower().startswith("title:"):
                title = line.split(":", 1)[1].strip().strip('"').strip("'")
        raw = raw[m.end():]
    if not title:
        h = H1_RE.search(raw)
        title = h.group(1) if h else Path(path).stem.replace("-", " ").title()
    md = markdown.Markdown(extensions=[
        "tables", "attr_list", "def_list", "footnotes", "abbr", "md_in_html",
        "admonition", "sane_lists", "toc",
        "pymdownx.superfences", "pymdownx.highlight", "pymdownx.inlinehilite",
        "pymdownx.tasklist", "pymdownx.tilde", "pymdownx.betterem",
    ], extension_configs={
        "toc": {"permalink": True},
        "pymdownx.highlight": {"use_pygments": True, "pygments_lang_class": True},
        "pymdownx.tasklist": {"custom_checkbox": True},
    })
    html = md.convert(raw)
    toc = getattr(md, "toc_tokens", [])
    plain = TAG_RE.sub(" ", html)
    plain = re.sub(r"\s+", " ", plain).strip()
    return title, html, toc, plain


def rewrite_md_links(html: str) -> str:
    def repl(m):
        tgt, frag = m.group(1), m.group(2) or ""
        if tgt.startswith(("http://", "https://", "mailto:", "//")):
            return m.group(0)
        return f'href="{tgt}.html{frag}"'
    return MDLINK_RE.sub(repl, html)


def _collect(tokens, acc):
    for t in tokens:
        if t["level"] in (2, 3):
            acc.append((t["level"], t["id"], t["name"]))
        _collect(t.get("children", []), acc)


def toc_html(tokens) -> str:
    acc = []
    _collect(tokens, acc)
    if not acc:
        return ""
    rows = [
        f'<a class="{"lvl3" if lvl == 3 else ""}" href="#{hid}">{name}</a>'
        for lvl, hid, name in acc
    ]
    return '<div class="t">On this page</div>' + "".join(rows)


def flatten(nav):
    out = []  # (label, target, section)
    for label, target in nav:
        if isinstance(target, list):
            for clabel, ctarget in target:
                out.append((clabel, ctarget, label))
        else:
            out.append((label, target, None))
    return out


def html_path(md_path: str) -> str:
    return md_path[:-3] + ".html" if md_path.endswith(".md") else md_path


def root_prefix(hp: str) -> str:
    return "../" * hp.count("/")


def sidebar_html(current_hp: str, root: str) -> str:
    parts = []
    for label, target in NAV:
        if isinstance(target, list):
            parts.append(f'<div class="sb-grp">{label}</div>')
            for clabel, ctarget in target:
                hp = html_path(ctarget)
                on = " on" if hp == current_hp else ""
                parts.append(f'<a class="{on.strip()}" href="{root}{hp}">{clabel}</a>')
        else:
            hp = html_path(target)
            on = " on" if hp == current_hp else ""
            parts.append(f'<a class="{on.strip()}" href="{root}{hp}">{label}</a>')
    return "\n".join(parts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="site")
    args = ap.parse_args()

    out = Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    template = Path("docs-theme/base.html").read_text(encoding="utf-8")
    flat = flatten(NAV)
    order = [html_path(t) for _, t, _ in flat]
    labels = {html_path(t): lbl for lbl, t, _ in flat}
    sections = {html_path(t): sec for lbl, t, sec in flat}

    all_md = sorted(p.relative_to("docs").as_posix() for p in Path("docs").rglob("*.md"))
    search = []

    for mdp in all_md:
        hp = html_path(mdp)
        root = root_prefix(hp)
        title, body, toc, plain = md_to_html(mdp)
        body = rewrite_md_links(body)
        nav_label = labels.get(hp, title)
        section = sections.get(hp)

        # breadcrumb
        if section:
            crumb = f"<b>{section}</b> &rsaquo; {nav_label}"
        else:
            crumb = nav_label

        # prev / next (only for pages in nav)
        pager = ""
        if hp in order:
            i = order.index(hp)
            prev_c = next_c = '<span class="empty"></span>'
            if i > 0:
                php = order[i - 1]
                prev_c = f'<a href="{root}{php}"><div class="l">&lsaquo; Previous</div><div class="ti">{labels[php]}</div></a>'
            if i < len(order) - 1:
                nhp = order[i + 1]
                next_c = f'<a class="next" href="{root}{nhp}"><div class="l">Next &rsaquo;</div><div class="ti">{labels[nhp]}</div></a>'
            pager = prev_c + next_c

        page = (template
                .replace("__TITLE__", nav_label)
                .replace("__DESC__", (plain[:150] + "…") if len(plain) > 150 else plain)
                .replace("__ROOT__", root)
                .replace("__SIDEBAR__", sidebar_html(hp, root))
                .replace("__CRUMB__", crumb)
                .replace("__EDIT__", f"{REPO}/edit/main/docs/{mdp}")
                .replace("__CONTENT__", body)
                .replace("__PAGER__", pager)
                .replace("__TOC__", toc_html(toc)))

        dest = out / hp
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(page, encoding="utf-8")

        search.append({"t": nav_label, "u": hp, "s": section or "Docs", "x": plain[:1600]})

    # assets
    shutil.copytree("docs-theme/assets", out / "assets")
    code_css = HtmlFormatter(style="dracula").get_style_defs(".highlight")
    (out / "assets" / "code.css").write_text(
        code_css + "\n.highlight,.highlight pre{background:transparent}\n", encoding="utf-8")
    (out / "search.json").write_text(json.dumps(search, ensure_ascii=False), encoding="utf-8")

    print(f"built {len(all_md)} pages -> {out}/  (nav pages: {len(order)})")


if __name__ == "__main__":
    main()

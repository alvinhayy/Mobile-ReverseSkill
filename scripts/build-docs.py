#!/usr/bin/env python3
"""Mobile-ReverseSkill docs — tiny static generator (GitBook-style, EN/ID i18n).

English is the canonical source in docs/**. Indonesian overrides live in
i18n/id/** (same relative paths); any page without a translation falls back to
English. English builds at the site root, Indonesian under /id/.

    python3 scripts/build-docs.py [--out site]
"""
from __future__ import annotations
import argparse, json, re, shutil
from pathlib import Path

import markdown
from pygments.formatters import HtmlFormatter

REPO = "https://github.com/alvinhayy/Mobile-ReverseSkill"
LANGS = ["en", "id"]
DEFAULT = "en"
I18N_DIR = Path("i18n")

# ---- localized UI strings -------------------------------------------------
UI = {
    "en": {"sub": "authorized mobile RE toolkit", "search": "Search docs…",
           "onthispage": "On this page", "prev": "Previous", "next": "Next",
           "nomatch": "No matches", "footer": "MIT · authorized use only",
           "edit": "Edit", "untranslated": None},
    "id": {"sub": "toolkit RE mobile (otorisasi)", "search": "Cari dokumen…",
           "onthispage": "Di halaman ini", "prev": "Sebelumnya", "next": "Berikutnya",
           "nomatch": "Tidak ada hasil", "footer": "MIT · hanya penggunaan resmi",
           "edit": "Edit",
           "untranslated": "Halaman ini belum tersedia dalam Bahasa Indonesia — "
                           "menampilkan versi Inggris."},
}

# ---- localized nav / breadcrumb labels (keyed by English label) ------------
NAVLABEL = {
    "id": {
        "Home": "Beranda", "Getting started": "Mulai",
        "Workflow & MASTG": "Alur kerja & MASTG", "Tooling matrix": "Matriks tooling",
        "Roadmap": "Roadmap", "Commands": "Perintah", "Skills": "Skill",
        "Static analysis": "Analisis statis", "Flutter": "Flutter",
        "React Native": "React Native", "iOS reversing": "Reversing iOS",
        "iOS — no jailbreak": "iOS — tanpa jailbreak", "Dynamic": "Dinamis",
        "Lab & MCP setup": "Lab & setup MCP", "Frida & Objection": "Frida & Objection",
        "Bypass reference": "Referensi bypass", "Figma-scoped analysis": "Analisis berbasis Figma",
        "Attack surface": "Permukaan serangan", "Attack surface & loot": "Permukaan serangan & loot",
        "Commercial protectors": "Proteksi komersial", "Vuln classes": "Kelas kerentanan",
        "Android": "Android", "iOS": "iOS", "Research archive": "Arsip riset",
    },
}

# (label, target) — target is a md path under docs/, or a list of children.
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
H1_CLOSE_RE = re.compile(r"</h1>")
TAG_RE = re.compile(r"<[^>]+>")
MDLINK_RE = re.compile(r'href="([^"#?]+?)\.md(#[^"]*)?"')


def lang_prefix(lang):
    return "" if lang == DEFAULT else lang + "/"


def label(lang, en_label):
    return NAVLABEL.get(lang, {}).get(en_label, en_label)


def html_path(md_path):
    return md_path[:-3] + ".html" if md_path.endswith(".md") else md_path


def out_path(lang, hp):
    return lang_prefix(lang) + hp


def root_prefix(outpath):
    return "../" * outpath.count("/")


def src_file(lang, mdp):
    """Return (Path, translated?). Falls back to English when no translation."""
    if lang != DEFAULT:
        cand = I18N_DIR / lang / mdp
        if cand.exists():
            return cand, True
    return Path("docs") / mdp, (lang == DEFAULT)


def md_to_html(fpath):
    raw = fpath.read_text(encoding="utf-8")
    title = None
    m = FM_RE.match(raw)
    if m:
        for line in m.group(1).splitlines():
            if line.strip().lower().startswith("title:"):
                title = line.split(":", 1)[1].strip().strip('"').strip("'")
        raw = raw[m.end():]
    if not title:
        h = H1_RE.search(raw)
        title = h.group(1) if h else fpath.stem.replace("-", " ").title()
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
    plain = re.sub(r"\s+", " ", TAG_RE.sub(" ", html)).strip()
    return title, html, toc, plain


def rewrite_md_links(html):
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


def toc_html(tokens, lang):
    acc = []
    _collect(tokens, acc)
    if not acc:
        return ""
    rows = [f'<a class="{"lvl3" if lvl == 3 else ""}" href="#{hid}">{name}</a>'
            for lvl, hid, name in acc]
    return f'<div class="t">{UI[lang]["onthispage"]}</div>' + "".join(rows)


def sidebar_html(current_hp, root, lang):
    pref = lang_prefix(lang)
    parts = []
    for lbl, target in NAV:
        if isinstance(target, list):
            parts.append(f'<div class="sb-grp">{label(lang, lbl)}</div>')
            for clbl, ctgt in target:
                hp = html_path(ctgt)
                on = "on" if hp == current_hp else ""
                parts.append(f'<a class="{on}" href="{root}{pref}{hp}">{label(lang, clbl)}</a>')
        else:
            hp = html_path(target)
            on = "on" if hp == current_hp else ""
            parts.append(f'<a class="{on}" href="{root}{pref}{hp}">{label(lang, lbl)}</a>')
    return "\n".join(parts)


def lang_switch_html(hp, root, lang):
    out = []
    for code, text in (("en", "EN"), ("id", "ID")):
        href = root + lang_prefix(code) + hp
        out.append(f'<a class="{"on" if code == lang else ""}" href="{href}">{text}</a>')
    return '<div class="langswitch">' + "".join(out) + "</div>"


def flatten(nav):
    out = []
    for lbl, target in nav:
        if isinstance(target, list):
            for clbl, ctgt in target:
                out.append((clbl, ctgt, lbl))
        else:
            out.append((lbl, target, None))
    return out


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

    for lang in LANGS:
        pref = lang_prefix(lang)
        search = []
        for mdp in all_md:
            hp = html_path(mdp)
            op = out_path(lang, hp)
            root = root_prefix(op)
            fpath, translated = src_file(lang, mdp)
            _title, body, toc, plain = md_to_html(fpath)
            body = rewrite_md_links(body)

            if not translated and UI[lang]["untranslated"]:
                note = (f'<div class="admonition note"><p class="admonition-title">i18n</p>'
                        f'<p>{UI[lang]["untranslated"]}</p></div>')
                body = (H1_CLOSE_RE.sub("</h1>\n" + note, body, count=1)
                        if H1_CLOSE_RE.search(body) else note + body)

            nav_label = label(lang, labels.get(hp)) if hp in labels else _title
            section = sections.get(hp)
            crumb = f"<b>{label(lang, section)}</b> &rsaquo; {nav_label}" if section else nav_label

            pager = ""
            if hp in order:
                i = order.index(hp)
                prev_c = next_c = '<span class="empty"></span>'
                if i > 0:
                    php = order[i - 1]
                    prev_c = (f'<a href="{root}{pref}{php}"><div class="l">&lsaquo; '
                              f'{UI[lang]["prev"]}</div><div class="ti">{label(lang, labels[php])}</div></a>')
                if i < len(order) - 1:
                    nhp = order[i + 1]
                    next_c = (f'<a class="next" href="{root}{pref}{nhp}"><div class="l">'
                              f'{UI[lang]["next"]} &rsaquo;</div><div class="ti">{label(lang, labels[nhp])}</div></a>')
                pager = prev_c + next_c

            page = (template
                    .replace("__LANG__", lang)
                    .replace("__TITLE__", nav_label)
                    .replace("__DESC__", (plain[:150] + "…") if len(plain) > 150 else plain)
                    .replace("__ROOT__", root)
                    .replace("__BRANDSUB__", UI[lang]["sub"])
                    .replace("__SEARCHPH__", UI[lang]["search"])
                    .replace("__SEARCHURL__", root + pref + "search.json")
                    .replace("__LANGSWITCH__", lang_switch_html(hp, root, lang))
                    .replace("__FOOTER__", UI[lang]["footer"])
                    .replace("__EDITLABEL__", UI[lang]["edit"])
                    .replace("__SIDEBAR__", sidebar_html(hp, root, lang))
                    .replace("__CRUMB__", crumb)
                    .replace("__EDIT__", f"{REPO}/edit/main/docs/{mdp}")
                    .replace("__CONTENT__", body)
                    .replace("__PAGER__", pager)
                    .replace("__TOC__", toc_html(toc, lang)))

            dest = out / op
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(page, encoding="utf-8")
            search.append({"t": nav_label, "u": hp, "s": label(lang, section) if section else "Docs",
                           "x": plain[:1600]})

        (out / pref / "search.json").write_text(json.dumps(search, ensure_ascii=False), encoding="utf-8")

    # shared assets (once)
    shutil.copytree("docs-theme/assets", out / "assets")
    code_css = HtmlFormatter(style="dracula").get_style_defs(".highlight")
    (out / "assets" / "code.css").write_text(
        code_css + "\n.highlight,.highlight pre{background:transparent}\n", encoding="utf-8")

    print(f"built {len(all_md)} pages x {len(LANGS)} langs -> {out}/")


if __name__ == "__main__":
    main()

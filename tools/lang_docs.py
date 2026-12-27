#!/usr/bin/env python3
"""
lang_docs.py: list the documents that the AI language helper (playground/any-language.html) can
translate, into playground/lang-kit/docs.json. The helper reads each English document from this
site and cuts it into pieces in the browser, so documents need no kit, only this list.

Run from the site root after adding or renaming a teacher pack, manual or guide:
    python tools/lang_docs.py
Uses only the Python standard library.
"""
import html
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
PG = ROOT / "playground"
ALIAS = {"titration": "equilibrium"}  # the acid-base playground's pack kept its old name
SUITE = ["guide.html", "teacher-guide.html", "xenochem-teacher-guide.html", "planning-guide.html"]


def title_of(path):
    m = re.search(r"<title>(.*?)</title>", path.read_text(encoding="utf-8"), re.S)
    t = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip() if m else path.stem
    return re.sub(r"\s*·\s*Chem Lab Playground$", "", t)


def main():
    docs = []
    for p in sorted(PG.glob("*-teacher-pack.html")):
        app = p.name[: -len("-teacher-pack.html")]
        docs.append({"path": p.name, "app": ALIAS.get(app, app), "kind": "pack", "title": title_of(p)})
    for p in sorted((PG / "manuals").glob("*.html")):
        m = re.match(r"(.+)-(quick|manual)\.html$", p.name)
        if m:
            docs.append({"path": "manuals/" + p.name, "app": m.group(1), "kind": m.group(2), "title": title_of(p)})
    for name in SUITE:
        if (PG / name).exists():
            docs.append({"path": name, "app": "", "kind": "guide", "title": title_of(PG / name)})
    out = PG / "lang-kit" / "docs.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(docs, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out.relative_to(ROOT)}: {len(docs)} documents")


if __name__ == "__main__":
    main()

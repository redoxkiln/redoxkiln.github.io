#!/usr/bin/env python3
"""
i18n_html.py: build a translated copy of an English HTML page from a translation table.

English stays the source. The tool cuts the page into translation units (each
paragraph, heading, list item, button label and so on, kept with its inline tags,
plus the alt, title, aria-label and meta text) and swaps each unit for its
translation. A unit with no translation stays in English, so a new English
sentence never breaks the translated page; `todo` lists what still needs work.

Commands (run from the repository root):
    python tools/i18n_html.py extract  SRC.html TABLE.json   add new units to the table (empty translation)
    python tools/i18n_html.py todo     SRC.html TABLE.json   list units with no translation, and stale ones
    python tools/i18n_html.py build    SRC.html TABLE.json OUT.html [--lang es-MX] [--depth 1]
                                       [--sims-lang es] [--switch HTML] [--url CANONICAL]
                                       [--map english/path=translated/path ...]
    python tools/i18n_html.py sheet    TABLE.json OUT.csv    spreadsheet for a reviewer (English, Spanish, notes)

TABLE.json is {"English unit": "translation", ...}. Keys are the unit's HTML with
runs of whitespace squeezed to one space. A translation keeps the same tags and
links as the English, in whatever order the sentence needs.

Uses only the Python standard library.
"""
import html.parser
import json
import re
import sys

INLINE = {"a", "abbr", "b", "bdi", "br", "cite", "code", "data", "dfn", "em", "i", "kbd",
          "mark", "q", "s", "samp", "small", "span", "strong", "sub", "sup", "time", "u",
          "var", "wbr", "img"}
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr"}
SKIP = {"script", "style", "svg", "math", "code", "pre", "kbd", "samp", "noscript", "template"}
ATTRS = ("alt", "title", "aria-label", "placeholder")
META_NAMES = {"description", "og:title", "og:description", "og:image:alt", "twitter:title",
              "twitter:description", "twitter:image:alt"}


def squeeze(s):
    return re.sub(r"\s+", " ", s).strip()


def has_words(s):
    text = re.sub(r"<[^>]*>", " ", s)
    text = re.sub(r"&[#\w]+;", " ", text)
    return re.search(r"[A-Za-z]{2,}", text) is not None


class Node:
    __slots__ = ("tag", "attrs", "s0", "s1", "e0", "e1", "kids", "parent", "raw_start")

    def __init__(self, tag, attrs, s0, s1, parent):
        self.tag, self.attrs, self.s0, self.s1 = tag, attrs, s0, s1
        self.e0 = self.e1 = None
        self.kids = []
        self.parent = parent


class Text:
    __slots__ = ("s0", "s1")
    tag = "#text"

    def __init__(self, s0, s1):
        self.s0, self.s1 = s0, s1


class Tree(html.parser.HTMLParser):
    def __init__(self, src):
        super().__init__(convert_charrefs=False)
        self.src = src
        self.line_off = [0]
        for m in re.finditer("\n", src):
            self.line_off.append(m.end())
        self.root = Node("#root", [], 0, 0, None)
        self.cur = self.root
        self.feed(src)
        self.close()
        n = self.cur
        while n is not self.root:
            n.e0 = n.e1 = len(src)
            n = n.parent

    def off(self):
        line, col = self.getpos()
        return self.line_off[line - 1] + col

    def handle_starttag(self, tag, attrs):
        s0 = self.off()
        raw = self.get_starttag_text()
        node = Node(tag, attrs, s0, s0 + len(raw), self.cur)
        self.cur.kids.append(node)
        if tag in VOID:
            node.e0 = node.e1 = node.s1
        else:
            self.cur = node

    def handle_startendtag(self, tag, attrs):
        s0 = self.off()
        raw = self.get_starttag_text()
        node = Node(tag, attrs, s0, s0 + len(raw), self.cur)
        node.e0 = node.e1 = node.s1
        self.cur.kids.append(node)

    def handle_endtag(self, tag):
        e0 = self.off()
        e1 = self.src.index(">", e0) + 1
        n = self.cur
        while n is not self.root and n.tag != tag:
            n = n.parent
        if n is self.root:
            return  # stray end tag
        m = self.cur
        while m is not n:  # close anything left open inside it
            m.e0 = m.e1 = e0
            m = m.parent
        n.e0, n.e1 = e0, e1
        self.cur = n.parent

    def _text(self, length):
        s0 = self.off()
        self.cur.kids.append(Text(s0, s0 + length))

    def handle_data(self, data):
        self._text(len(data))

    def handle_entityref(self, name):
        s0 = self.off()
        end = s0 + 1 + len(name)
        if self.src[end:end + 1] == ";":
            end += 1
        self.cur.kids.append(Text(s0, end))

    def handle_charref(self, name):
        s0 = self.off()
        end = self.src.index(";", s0) + 1 if ";" in self.src[s0:s0 + 12] else s0 + len(name) + 2
        self.cur.kids.append(Text(s0, end))


def all_inline(node):
    for k in node.kids:
        if k.tag == "#text":
            continue
        if k.tag not in INLINE or k.tag in SKIP:
            return False
        if not all_inline(k):
            return False
    return True


def collect(src):
    """Return a list of (start, end, kind) spans: kind 'html' for element content, 'attr' for attribute values."""
    tree = Tree(src)
    spans = []

    def attr_spans(node):
        raw = src[node.s0:node.s1]
        d = dict(node.attrs)
        names = list(ATTRS)
        if node.tag == "meta" and (d.get("name") in META_NAMES or d.get("property") in META_NAMES):
            names.append("content")
        if node.tag == "input" and d.get("type") in ("button", "submit", "reset"):
            names.append("value")
        for name in names:
            m = re.search(r'\s' + re.escape(name) + r'\s*=\s*("([^"]*)"|\'([^\']*)\')', raw)
            if not m:
                continue
            g = 2 if m.group(2) is not None else 3
            val = m.group(g)
            if has_words(val):
                spans.append((node.s0 + m.start(g), node.s0 + m.end(g), "attr"))

    def walk(node):
        if node.tag in SKIP:
            if node.tag == "svg":  # read out loud by screen readers; its contents stay as they are
                attr_spans(node)
            return
        if node.tag != "#root":
            attr_spans(node)
        if node.tag == "title":
            spans.append((node.s1, node.e0, "html"))
            return
        if node.tag != "#root" and node.tag not in INLINE and node.kids and all_inline(node):
            seg = src[node.s1:node.e0]
            if has_words(seg):
                spans.append((node.s1, node.e0, "html"))
                for k in node.kids:
                    inner_attrs(k)
                return
        # mixed content: runs of inline nodes between block children
        run = []

        def flush():
            if not run:
                return
            a, b = run[0].s0, (run[-1].e1 if run[-1].tag != "#text" else run[-1].s1)
            seg = src[a:b]
            if has_words(seg):
                # trim surrounding whitespace so layout is kept
                lead = len(seg) - len(seg.lstrip())
                trail = len(seg) - len(seg.rstrip())
                spans.append((a + lead, b - trail, "html"))
                for k in run:
                    inner_attrs(k)
            else:
                for k in run:
                    if k.tag != "#text":
                        walk(k)
            run.clear()

        for k in node.kids:
            if k.tag == "#text" or (k.tag in INLINE and k.tag not in SKIP and all_inline(k)):
                run.append(k)
            else:
                flush()
                walk(k)
        flush()

    def inner_attrs(node):
        if node.tag == "#text":
            return
        attr_spans(node)
        for k in node.kids:
            inner_attrs(k)

    walk(tree.root)
    spans.sort()
    return spans


START_TAG = re.compile(r"<(\w+)(\s[^<>]*?)?(/?)>")


def keyed(seg):
    """Unit key: whitespace squeezed, and every start tag that has attributes written as <tag#n>,
    so a translator sees only words and simple tags. Returns (key, {n: original start tag})."""
    tags, n = {}, [0]

    def rep(m):
        if not m.group(2) or not m.group(2).strip():
            return m.group(0)
        n[0] += 1
        tags[n[0]] = m.group(0)
        return "<%s#%d%s>" % (m.group(1), n[0], m.group(3))

    return squeeze(START_TAG.sub(rep, seg)), tags


def units(src):
    out = []
    for a, b, kind in collect(src):
        key = squeeze(src[a:b]) if kind == "attr" else keyed(src[a:b])[0]
        if key and key not in out:
            out.append(key)
    return out


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save(path, table):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(table, f, ensure_ascii=False, indent=1)
        f.write("\n")


def tags_of(s):
    return sorted(re.findall(r"<(/?\w+(?:#\d+)?)", s))


def check_tags(table):
    bad = []
    for en, tr in table.items():
        if tr and not en.startswith("@") and tags_of(en) != tags_of(tr):
            bad.append(en)
    return bad


def rewrite_links(page, depth, sims_lang, local_pages):
    up = "../" * depth

    def fix(m):
        attr, q, url = m.group(1), m.group(2), m.group(3)
        if url.startswith("/chem-sims/sims/") and url.endswith(".html") and sims_lang:
            url = url.replace("/chem-sims/sims/", "/chem-sims/sims/" + sims_lang + "/", 1)
        elif re.match(r"^(#|/|[a-z]+:)", url) or url == "":
            pass
        elif url in local_pages:
            url = local_pages[url]
        else:
            url = up + url
        return attr + "=" + q + url + q

    page = re.sub(r'\b(href|src)=(["\'])([^"\']*)\2', fix, page)
    # CSS url(...) in style blocks or attributes
    page = re.sub(r"url\((?!['\"]?(?:data:|/|[a-z]+:))(['\"]?)", lambda m: "url(" + m.group(1) + up, page)
    return page


def translate_attrs(tag, table):
    def rep(m):
        val = m.group(3)
        tr = table.get(squeeze(val)) if has_words(val) else None
        return m.group(1) + m.group(2) + (tr or val) + m.group(2)
    names = "|".join(re.escape(a) for a in ATTRS)
    return re.sub(r'(\s(?:' + names + r')\s*=\s*)(["\'])(.*?)\2', rep, tag)


def build(src, table, lang, depth, sims_lang, switch, local_pages, url=""):
    spans = collect(src)
    out, pos, missing = [], 0, 0
    for a, b, kind in spans:
        if a < pos:
            continue
        seg = src[a:b]
        out.append(src[pos:a])
        if kind == "attr":
            tr = table.get(squeeze(seg))
            out.append(tr if tr else seg)
            missing += 0 if tr else 1
        else:
            key, tags = keyed(seg)
            tr = table.get(key)
            if not tr:
                missing += 1
                tr = key
            tr = re.sub(r"<(\w+)#(\d+)(/?)>", lambda m: translate_attrs(tags[int(m.group(2))], table), tr)
            out.append(tr)
        pos = b
    out.append(src[pos:])
    page = "".join(out)
    page = re.sub(r'<html lang="[^"]*"', '<html lang="' + lang + '"', page, count=1)
    page = rewrite_links(page, depth, sims_lang, local_pages)
    # Translation-only blocks: <!--i18n:NAME--> in the English page becomes table["@NAME"].
    page = re.sub(r"<!--i18n:([\w-]+)-->", lambda m: table.get("@" + m.group(1), ""), page)
    if url:
        page = re.sub(r'(<link rel="canonical" href=")[^"]*', lambda m: m.group(1) + url, page)
        page = re.sub(r'(<meta property="og:url" content=")[^"]*', lambda m: m.group(1) + url, page)
    if switch:
        # the language switch: <a class="lang-switch" ...>...</a> in the English page points to the
        # translated page; in the translated page it points back to English.
        page = re.sub(r'<a class="lang-switch"[^>]*>.*?</a>', lambda m: switch, page, flags=re.S)
    return page, missing


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    cmd = argv[0]
    if cmd == "sheet":
        table = load(argv[1])
        import csv
        with open(argv[2], "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["#", "English", "Spanish", "Reviewer notes"])
            for i, (en, tr) in enumerate(table.items(), 1):
                w.writerow([i, en, tr, ""])
        return 0
    src_path, table_path = argv[1], argv[2]
    with open(src_path, encoding="utf-8") as f:
        src = f.read()
    # <!--en-only--> ... <!--/en-only--> blocks (such as the "versión en español" banner)
    # belong to the English page only: they are not translated and are left out of the build.
    src = re.sub(r"<!--en-only-->.*?<!--/en-only-->\n?", "", src, flags=re.S)
    table = load(table_path)
    found = units(src)
    if cmd == "extract":
        added = 0
        for u in found:
            if u not in table:
                table[u] = ""
                added += 1
        save(table_path, table)
        print(f"{len(found)} units in page, {added} new, {sum(1 for v in table.values() if not v)} untranslated")
        return 0
    if cmd == "todo":
        todo = [u for u in found if not table.get(u)]
        stale = [k for k in table if k not in found and not k.startswith("@")]
        for u in todo:
            print("TODO  " + u)
        for k in stale:
            print("STALE " + k)
        for k in check_tags(table):
            print("TAGS  " + k)
        print(f"{len(todo)} to translate, {len(stale)} stale")
        return 1 if todo else 0
    if cmd == "build":
        out_path = argv[3]
        opts = {"--lang": "es-MX", "--depth": "1", "--sims-lang": "", "--switch": "", "--url": ""}
        local = {}
        i = 4
        while i < len(argv):
            if argv[i] == "--map":
                k, v = argv[i + 1].split("=", 1)
                local[k] = v
            else:
                opts[argv[i]] = argv[i + 1]
            i += 2
        bad = check_tags(table)
        if bad:
            print("Tag or link mismatch, fix these translations first:")
            for k in bad:
                print("  " + k)
            return 1
        page, missing = build(src, table, opts["--lang"], int(opts["--depth"]), opts["--sims-lang"],
                              opts["--switch"], local, opts["--url"])
        with open(out_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(page)
        print(f"wrote {out_path}: {len(found) - missing} of {len(found)} units translated")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

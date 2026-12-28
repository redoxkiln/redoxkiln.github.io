#!/usr/bin/env python3
"""
scrub.py: privacy check for this toolkit.

It looks through every file in the repository (contents, file names and
image metadata), every commit message, and the commit author, and blocks
anything that could identify a school, its people, its courses or its
schedule.

The words it hunts for live in a PRIVATE terms file that is kept outside
the repository and is never committed. See SCRUB-CHECKLIST.md.

Commands (run from anywhere inside the repository):
    python tools/scrub.py doctor        check that setup is complete
    python tools/scrub.py check         scan every file in the folder now
    python tools/scrub.py history       scan every commit ever made (before going public)
    python tools/scrub.py strip FILE..  remove hidden metadata from PNG, JPEG or SVG images
The git hooks in .githooks/ run the other commands automatically:
    pre-commit, commit-msg FILE, pre-push

Options:
    --terms PATH     use a different private terms file
    --show-terms     print matched private terms in full (masked by default)

Uses only the Python standard library (Python 3.8 or newer).
"""

import gzip
import json
import os
import re
import subprocess
import sys
import unicodedata

# ---------------------------------------------------------------- settings

EXPECTED_AUTHOR_NAME = "Andrew Irvine"
NOREPLY_SUFFIX = "@users.noreply.github.com"
README_LINE = ("For teachers. Personal project. "
               "Not affiliated with or endorsed by any school.")
TERMS_ENV = "SCRUB_TERMS_FILE"
DEFAULT_TERMS = os.path.join(os.path.expanduser("~"), "scrub-private", "terms.txt")
ALLOW_FILE = os.path.join("tools", "scrub-allow.txt")

# Categories the private terms file should fill in. "students" is optional.
EXPECTED_CATEGORIES = ["school", "colleagues", "rooms", "courses", "labs", "lms"]
OPTIONAL_CATEGORIES = ["students", "places", "other"]

# File types that must never be committed (original documents, office files,
# formats that carry hidden author data we cannot reliably clean).
BLOCKED_EXTENSIONS = {
    ".doc", ".docx", ".docm", ".dot", ".dotx", ".odt", ".rtf", ".pages",
    ".xls", ".xlsx", ".xlsm", ".ods", ".csv", ".numbers",
    ".ppt", ".pptx", ".odp", ".key",
    ".pdf", ".heic", ".heif", ".tif", ".tiff", ".gif", ".webp", ".bmp",
    ".psd", ".ai", ".indd", ".mov", ".mp4", ".m4a", ".mp3", ".wav",
    ".zip", ".7z", ".rar", ".gdoc", ".gsheet", ".gslides", ".url", ".lnk",
    ".eml", ".msg", ".one", ".pst", ".ics", ".vcf",
}
BLOCKED_NAMES = {".ds_store", "thumbs.db", "desktop.ini", "icon\r"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".svg"}
# Raster images: their compressed bytes are not text, so private-term matching
# inside them only finds chance byte runs. Metadata is still checked (see scan_file).
RASTER_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico"}
# Embedded images (data:image/...;base64,...) inside text files, blanked before matching.
DATA_IMAGE_RE = re.compile(r"data:image/[A-Za-z0-9.+-]+;base64,[A-Za-z0-9+/=]+")
# The scrub tool's own files describe the patterns, so built-in checks would
# flag them. They are still checked against the private terms.
SELF_FILES = {"tools/scrub.py", "tools/scrub-allow.txt", "tools/scrub-terms.example.txt"}

# ------------------------------------------------------------ built-in checks
# These need no private information. Each is (label, regex, level).
# level BLOCK stops the commit; REVIEW is listed for a human to look at.

_I = re.IGNORECASE
BUILTIN_PATTERNS = [
    ("email address",
     re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "BLOCK"),
    ("school-type web domain",
     re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:edu|k12\.[a-z]{2}\.us|sch\.uk|"
                r"school\.nz|edu\.[a-z]{2}|schools?\.[a-z]{2,3})\b", _I), "BLOCK"),
    ("named school",
     re.compile(r"\b[A-Z][a-z]+(?: [A-Z][a-z]+)* (?:High|Middle|Elementary|"
                r"Day|Country Day|Preparatory|Prep|Upper|Lower) School\b"), "BLOCK"),
    ("named academy or district",
     re.compile(r"\b[A-Z][a-z]+(?: [A-Z][a-z]+)* (?:Academy|School District|"
                r"Unified|ISD|USD)\b"), "BLOCK"),
    ("school or LMS web link",
     re.compile(r"(?:instructure\.com|canvas\.[\w-]+\.\w+|schoology\.com|"
                r"classroom\.google\.com|blackboard\.com|brightspace|d2l\.com|"
                r"\bschoology\b|infinite ?campus|"
                r"moodle|powerschool|infinitecampus|aeries|skyward|veracross|"
                r"blackbaud|myschoolapp|edmodo|seesaw\.me|teams\.microsoft\.com|"
                r"sharepoint\.com|onedrive\.live|1drv\.ms|docs\.google\.com|"
                r"drive\.google\.com|forms\.gle|forms\.office\.com|"
                r"quizlet\.com/class|gimkit|edpuzzle\.com|turnitin|apclassroom|"
                r"myap\.collegeboard|webassign|savvas|pearsonrealize)", _I), "BLOCK"),
    ("LMS course or section ID",
     re.compile(r"(?:/courses?/\d{3,}|\bcourse[_ -]?id\s*[=:]\s*\w+|"
                r"\bsection[_ -]?id\s*[=:]\s*\w+|[?&]id=\d{3,})", _I), "BLOCK"),
    ("room number",
     re.compile(r"\b(?:room|rm\.?|classroom|lab room)\s*#?\s*[A-Z]?-?\d{2,4}[A-Z]?\b", _I),
     "BLOCK"),
    ("class period or schedule",
     re.compile(r"\b(?:\d(?:st|nd|rd|th)|first|second|third|fourth|fifth|sixth|"
                r"seventh|eighth)[\s-]+(?:period|block|hour)\b|\b[AB]-day\b|"
                r"\bbell schedule\b|\b(?:period|block)\s+[1-9]\s+"
                r"(?:class|students|section|kids)\b", _I), "BLOCK"),
    ("phone number",
     re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)"), "BLOCK"),
    ("student ID",
     re.compile(r"\b(?:student\s*(?:id|number|no\.?|#)|stu\.?\s*id)\s*[:#]?\s*\w*\d", _I),
     "BLOCK"),
    ("personal computer path",
     re.compile(r"(?:/Users/|/home/|[A-Z]:\\Users\\|[A-Z]:/Users/|\\\\[\w.-]+\\)"
                r"[^\s/\\]+|OneDrive\s*-\s*\S|Creative Cloud Files|"
                r"Shared drives/|My Drive/", _I), "BLOCK"),
    ("possible course code",
     re.compile(r"\b[A-Z]{2,5}[- ]?(?!(?:19|20)\d\d\b)\d{3,4}[A-Z]?\b"), "REVIEW"),
    ("assessment content",
     re.compile(r"\b(?:answer key|answers?:|correct answer|distractors?|test bank|"
                r"question bank|item bank|free[- ]response|FRQs?|MCQs?|"
                r"College Board|AP Classroom|secure (?:exam|test|material)|"
                r"unit test|quiz \d|points? each|\d+\s*pts?\b|\d+\s*points?\b|"
                r"rubric|score[sd]? out of|grade distribution|class average)", _I),
     "REVIEW"),
]

# Common given names. A realistic name in an example looks like a real student.
# Use obvious placeholders ("Student A", "Lab Partner 2") instead. Ordinary
# English words (Will, May, Grace, Hope...) are left out to avoid noise.
COMMON_NAMES = set("""
Aaliyah Aaron Abigail Adam Adrian Aiden Alex Alexa Alexander Alexis Alice Alicia
Allison Alyssa Amanda Amber Amelia Amy Ana Andrea Andres Angel Angela Anna Anthony
Antonio Arjun Aria Ariana Ashley Austin Ava Avery Benjamin Brandon Brian Brianna
Brittany Brooke Caleb Cameron Camila Carlos Caroline Carter Catherine Chloe
Christian Christopher Claire Cody Connor Daniel David Derek Diana Diego Dylan
Edward Eli Elijah Elizabeth Ella Emily Emma Eric Ethan Evan Evelyn Gabriel
Gabriella Gavin Hailey Hannah Harper Hayden Hunter Ian Isaac Isabella Isaiah
Jack Jackson Jacob Jada Jake James Jasmine Jason Javier Jayden Jennifer Jeremy
Jessica Jonathan Jordan Jorge Jose Joseph Joshua Juan Julia Julian Justin
Kaitlyn Katherine Kayla Kevin Kimberly Kyle Laura Lauren Layla Leah Liam Lily
Logan Lucas Lucy Luis Luke Madeline Madison Maria Mason Matthew Maya Megan
Melissa Mia Michael Michelle Miguel Natalie Nathan Nicholas Nicole Noah Nora
Olivia Owen Priya Rachel Rahul Rebecca Riley Robert Ryan Samantha Samuel Sara
Sarah Scarlett Sebastian Sofia Sophia Stephanie Steven Sydney Taylor Thomas
Tyler Valeria Vanessa Victoria William Wyatt Xavier Zachary Zoe Wei Ming Jun
Hiroshi Yuki Kenji Aisha Fatima Omar Ali Mohammed Ahmed Ananya Rohan Aditya
Neha Pooja Vikram Sanjay Ravi Deepa Kavya Ishaan Mei Lin Chen Jia Hao Yan
""".split())


# ------------------------------------------------------------------ helpers

def normalize(text):
    """Lower-case, drop accents, split camelCase, turn punctuation into spaces."""
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.casefold()
    text = re.sub(r"[^0-9a-z]+", " ", text)
    return " ".join(text.split())


def mask(term):
    return " ".join(w[0] + "*" * (len(w) - 1) for w in term.split())


def git(*args, check=True, input_bytes=None):
    proc = subprocess.run(["git"] + list(args), input=input_bytes,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and proc.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args),
                                                  proc.stderr.decode("utf-8", "replace").strip()))
    return proc.stdout


def repo_root():
    try:
        return git("rev-parse", "--show-toplevel").decode().strip()
    except Exception:
        return None


class Finding(object):
    def __init__(self, level, where, label, detail="", secret_term=None):
        self.level = level              # "BLOCK" or "REVIEW"
        self.where = where              # e.g. "notes/lab.md:12"
        self.label = label              # what kind of problem
        self.detail = detail            # matched text (non-secret)
        self.secret_term = secret_term  # private term (masked when printed)

    def render(self, show_terms):
        text = "%-6s %s  [%s]" % (self.level, self.where, self.label)
        if self.secret_term is not None:
            shown = self.secret_term if show_terms else mask(self.secret_term)
            text += "  matched a private term: \"%s\"" % shown
        elif self.detail:
            text += "  \"%s\"" % self.detail[:80]
        return text


# ------------------------------------------------------------ private terms

class Term(object):
    def __init__(self, category, raw, line_no):
        self.category = category
        self.raw = raw
        self.line_no = line_no
        self.regex = None
        if raw.startswith("re:"):
            self.regex = re.compile(raw[3:].strip(), _I)
            self.norm = self.squashed = ""
        else:
            self.norm = normalize(raw)
            self.squashed = self.norm.replace(" ", "")

    def matches(self, raw_line, norm_line, squashed_line):
        if self.regex is not None:
            return bool(self.regex.search(raw_line))
        if not self.norm:
            return False
        if (" " + self.norm + " ") in (" " + norm_line + " "):
            return True
        # Catches run-together forms: domains, usernames, file names.
        return len(self.squashed) >= 6 and self.squashed in squashed_line


def terms_path(cli_value=None):
    """Where the private terms file is, in order of preference:
    --terms option, SCRUB_TERMS_FILE setting, a scrub-private folder sitting
    NEXT TO the repository folder, then scrub-private in the home folder."""
    if cli_value or os.environ.get(TERMS_ENV):
        return cli_value or os.environ.get(TERMS_ENV)
    root = repo_root()
    if root:
        sibling = os.path.join(os.path.dirname(root), "scrub-private", "terms.txt")
        if os.path.isfile(sibling):
            return sibling
    return DEFAULT_TERMS


def load_terms(path):
    """Returns (terms, problem). Fails closed: a problem blocks every commit."""
    if not os.path.isfile(path):
        return [], "Private terms file not found at %s" % path
    root = repo_root()
    if root:
        try:
            inside = os.path.commonpath([os.path.realpath(path),
                                         os.path.realpath(root)]) == os.path.realpath(root)
        except ValueError:
            inside = False
        if inside:
            return [], "Private terms file is inside the repository; move it outside: %s" % path
    terms, category = [], "other"
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            head = re.fullmatch(r"\[([A-Za-z][\w-]*)\]", s)
            if head:
                category = head.group(1).lower()
                continue
            try:
                terms.append(Term(category, s, n))
            except re.error as exc:
                return [], "Line %d of the terms file is not a valid pattern (%s)" % (n, exc)
    if not terms:
        return [], "Private terms file is empty: %s" % path
    return terms, None


def load_allow(root):
    allow = set()
    path = os.path.join(root or ".", ALLOW_FILE)
    if os.path.isfile(path):
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            for line in fh:
                s = line.split("#", 1)[0].strip()
                if s:
                    allow.add(s.casefold())
    return allow


# ------------------------------------------------------------- the scanner

class Scanner(object):
    def __init__(self, terms, allow):
        self.terms = terms
        self.allow = allow
        self.findings = []
        self.twin = None  # how to find a PDF's same-name web page (None: the folder on disk)

    def add(self, *args, **kw):
        self.findings.append(Finding(*args, **kw))

    # -- text --------------------------------------------------------------
    def scan_lines(self, lines, where, builtins=True):
        norms = [normalize(l) for l in lines]
        squashes = [n.replace(" ", "") for n in norms]
        for i, line in enumerate(lines):
            loc = "%s:%d" % (where, i + 1)
            for t in self.terms:
                if t.matches(line, norms[i], squashes[i]):
                    self.add("BLOCK", loc, "private: " + t.category, secret_term=t.raw)
                elif t.regex is None and " " in t.norm and i + 1 < len(lines):
                    # a name split across two lines
                    jn = norms[i] + " " + norms[i + 1]
                    if (" " + t.norm + " ") in (" " + jn + " ") and not t.matches(
                            lines[i + 1], norms[i + 1], squashes[i + 1]):
                        self.add("BLOCK", loc, "private: " + t.category, secret_term=t.raw)
            if builtins:
                self.scan_builtins(line, loc)

    def allowed(self, text):
        return text.strip().casefold() in self.allow

    def allowed_in_context(self, line, m):
        """True if a longer allow entry (such as one exact link) appears in
        the line and covers this match. Other matches of the same pattern
        elsewhere still count."""
        hit = m.group(0).casefold()
        low = line.casefold()
        if len(low) != len(line):
            return False
        for entry in self.allow:
            if hit not in entry or entry == hit:
                continue
            start = low.find(entry)
            while start != -1:
                if start <= m.start() and start + len(entry) >= m.end():
                    return True
                start = low.find(entry, start + 1)
        return False

    def scan_builtins(self, line, loc):
        for label, rx, level in BUILTIN_PATTERNS:
            for m in rx.finditer(line):
                hit = m.group(0)
                if self.allowed(hit) or self.allowed_in_context(line, m):
                    continue
                if label == "email address":
                    low = hit.lower()
                    if (low.endswith(NOREPLY_SUFFIX) or
                            re.search(r"@example\.(?:com|org|net|edu)$", low)):
                        continue
                self.add(level, loc, label, hit)
        for m in re.finditer(r"\b[A-Z][a-z]+\b", line):
            w = m.group(0)
            if w in COMMON_NAMES and not self.allowed(w):
                self.add("BLOCK", loc, "realistic person name", w)

    # -- one file ----------------------------------------------------------
    def scan_file(self, path, data, label=None):
        """path: repo-relative with forward slashes. data: bytes.
        label: how to name the file in the report (defaults to path)."""
        real = path
        path = label or path
        self.scan_path(real, path)
        base = real.rsplit("/", 1)[-1]
        ext = os.path.splitext(base)[1].lower()

        if ext == ".pdf" and (self.twin or pdf_has_twin)(real):
            # A printable PDF made from a web page in the same folder (teacher-guide.pdf beside
            # teacher-guide.html). The web page holds the same words and is fully checked, so the PDF's
            # compressed bytes (which only give chance matches) are skipped. Its info fields
            # (title, author, subject, keywords, creator) are still checked. Andrew approved 2026-12-15.
            self.scan_lines(pdf_info(data), path + " (PDF info)", builtins=True)
            return
        if ext in BLOCKED_EXTENSIONS:
            self.add("BLOCK", path, "file type not allowed (%s)" % ext,
                     "rewrite the content from scratch in Markdown instead"
                     + (" (a PDF is allowed only beside a web page of the same name)" if ext == ".pdf" else ""))
        magic = sniff(data)
        if magic and ext not in IMAGE_EXTENSIONS | BLOCKED_EXTENSIONS:
            self.add("BLOCK", path, "file is really a %s" % magic)

        if ext in IMAGE_EXTENSIONS:
            problems = image_metadata(ext, data)
            if problems:
                self.add("BLOCK", path, "hidden image metadata: " + ", ".join(problems),
                         "fix with: python tools/scrub.py strip " + path)

        if ext in RASTER_IMAGE_EXTENSIONS:
            return  # no private-term matching inside image data
        if ext == ".gz":
            # Compressed bytes only give chance matches, so unpack the file and check the
            # real text with exactly the same rules. A .gz that will not unpack falls through
            # to the raw-bytes check below. Andrew approved 2026-12-27.
            try:
                inner = gzip.decompress(data)
            except Exception:
                inner = None
            if inner is not None:
                self.scan_file(real[:-3], inner, path + " (unpacked)")
                return
        if ext == ".json" and path.endswith(" (unpacked)"):
            # A language kit stores page code as JSON text, which doubles every backslash, so
            # "\\Cl\" looks like a \\server\share path. Undo the JSON escaping and check each
            # string (keys and values) with exactly the same rules. A file that will not parse
            # falls through to the plain-text check below. Andrew approved 2026-12-27.
            try:
                parsed = json.loads(data.decode("utf-8"))
            except Exception:
                parsed = None
            if parsed is not None:
                strings, stack = [], [parsed]
                while stack:
                    item = stack.pop()
                    if isinstance(item, dict):
                        strings.extend(k for k in item if isinstance(k, str))
                        stack.extend(item.values())
                    elif isinstance(item, list):
                        stack.extend(item)
                    elif isinstance(item, str):
                        strings.append(item)
                lines = []
                for s in strings:
                    lines.extend(DATA_IMAGE_RE.sub("data:image;base64,[image data]", s).splitlines())
                self.scan_lines(lines, path, builtins=real not in SELF_FILES)
                return

        text = as_text(data)
        if text is not None:
            text = DATA_IMAGE_RE.sub("data:image;base64,[image data]", text)
            lines = text.splitlines()
            self.scan_lines(lines, path, builtins=real not in SELF_FILES)
            if base.lower().startswith("readme"):
                self.check_readme(path, lines)
        else:
            # binary: still hunt for private terms in any readable strings
            for enc in ("latin-1", "utf-16-le"):
                s = data.decode(enc, "ignore")
                chunks = [c for c in re.split(r"[^\x20-\x7e -ɏ]+", s) if len(c) >= 4]
                before = len(self.findings)
                self.scan_lines(chunks, path + " (inside binary)", builtins=False)
                if len(self.findings) > before:
                    break

    def scan_path(self, path, label=None):
        label = label or path
        base = path.rsplit("/", 1)[-1]
        if base.lower() in BLOCKED_NAMES or base.startswith("~$"):
            self.add("BLOCK", label, "system or temporary file must not be committed")
        if re.search(r"(?i)scrub[-_ ]?terms(?!\.example)|scrub-private", path):
            self.add("BLOCK", label, "looks like the PRIVATE terms file; never commit it")
        readable = path.replace("/", " / ")
        self.scan_lines([readable], label + " (file name)")

    def check_readme(self, path, lines):
        for line in lines:
            s = line.strip()
            if not s or re.match(r"^#\s", s) or s.startswith("<!--"):
                continue
            s = re.sub(r"^[>*_\s]+|[*_\s]+$", "", s)
            if not s.startswith(README_LINE):
                self.add("BLOCK", path, "README must open with the required line",
                         README_LINE)
            return
        self.add("BLOCK", path, "README must open with the required line", README_LINE)

    # -- identity and messages ---------------------------------------------
    def check_identity(self, name, email, where):
        if name != EXPECTED_AUTHOR_NAME:
            self.add("BLOCK", where, "git name must be '%s'" % EXPECTED_AUTHOR_NAME, name)
        if not email.lower().endswith(NOREPLY_SUFFIX):
            self.add("BLOCK", where, "git email must be your GitHub noreply address",
                     "(an address ending in %s)" % NOREPLY_SUFFIX)

    def scan_message(self, text, where):
        lines = [l for l in text.splitlines() if not l.startswith("#")]
        self.scan_lines(lines, where)


# ------------------------------------------------------------ file helpers

def pdf_has_twin(path):
    """True if a .html file with the same name sits next to this .pdf in the repository folder.
    (Used for 'check' on the folder. Commits and history look in git itself: see twin_in_index and
    twin_in_commits, so a PDF passes from any working copy, not only the one that holds its page.)"""
    twin = path[:-4] + ".html"
    root = repo_root() or "."
    return os.path.isfile(os.path.join(root, twin))


def pdf_info(data):
    """The readable info fields of a PDF (title, author, subject, keywords, creator, producer)."""
    s = data.decode("latin-1", "ignore")
    out = []
    for key in ("Title", "Author", "Subject", "Keywords", "Creator", "Producer"):
        for m in re.finditer(r"/" + key + r"\s*\(((?:[^()\\]|\\.)*)\)", s):
            out.append(m.group(1))
        for m in re.finditer(r"/" + key + r"\s*<([0-9A-Fa-f\s]+)>", s):
            try:
                raw = bytes.fromhex(re.sub(r"\s", "", m.group(1)))
                out.append(raw.decode("utf-16") if raw[:2] in (b"\xfe\xff", b"\xff\xfe") else raw.decode("latin-1"))
            except ValueError:
                pass
    return out


def as_text(data):
    if b"\0" in data[:8000]:
        return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


def sniff(data):
    head = data[:8]
    if head.startswith(b"%PDF"):
        return "PDF"
    if head.startswith(b"PK\x03\x04"):
        return "zip or Office document"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "old Office document"
    if head.startswith(b"{\\rtf"):
        return "RTF document"
    if head.startswith(b"\x89PNG") or head.startswith(b"\xff\xd8\xff"):
        return "image"
    return None


PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_DROP = {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"}
JPEG_KEEP_APP = {0xE0, 0xE2, 0xEE}  # JFIF, ICC colour profile, Adobe colour info
SVG_PATTERNS = [
    ("metadata block", re.compile(r"<metadata\b.*?</metadata\s*>", re.S | _I)),
    ("editor file name", re.compile(r"\s(?:sodipodi:docname|inkscape:export-filename|"
                                    r"inkscape:export-xdpi|inkscape:export-ydpi)=\"[^\"]*\"")),
    ("embedded file link", re.compile(r"\s(?:xlink:)?href=\"file:[^\"]*\"", _I)),
]


def png_chunks(data):
    pos = len(PNG_SIG)
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8]
        end = pos + 12 + length
        yield ctype, data[pos:end]
        pos = end
        if ctype == b"IEND":
            break


def jpeg_segments(data):
    """Yields (marker, bytes) up to and including the image data."""
    pos = 2
    yield None, data[:2]
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            yield None, data[pos:]
            return
        marker = data[pos + 1]
        if marker == 0xDA or marker == 0xD9:  # start of scan / end: rest is image
            yield None, data[pos:]
            return
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            yield None, data[pos:pos + 2]
            pos += 2
            continue
        length = int.from_bytes(data[pos + 2:pos + 4], "big")
        yield marker, data[pos:pos + 2 + length]
        pos += 2 + length


def jpeg_drop(marker, seg):
    if marker is None:
        return False
    if marker == 0xFE:
        return True                                  # comment
    if 0xE0 <= marker <= 0xEF:
        if marker == 0xE2 and not seg[4:15].startswith(b"ICC_PROFILE"):
            return True                              # APP2 that is not a colour profile
        return marker not in JPEG_KEEP_APP           # EXIF, XMP, IPTC, etc.
    return False


def image_metadata(ext, data):
    found = []
    if ext == ".png":
        if not data.startswith(PNG_SIG):
            return ["not a real PNG"]
        found = sorted({c.decode("latin-1") for c, _ in png_chunks(data) if c in PNG_DROP})
    elif ext in (".jpg", ".jpeg"):
        if not data.startswith(b"\xff\xd8"):
            return ["not a real JPEG"]
        names = {0xE1: "EXIF/XMP", 0xED: "IPTC", 0xFE: "comment"}
        found = sorted({names.get(m, "APP%d" % (m - 0xE0)) for m, s in jpeg_segments(data)
                        if jpeg_drop(m, s)})
    elif ext == ".svg":
        text = data.decode("utf-8", "replace")
        found = [label for label, rx in SVG_PATTERNS if rx.search(text)]
    return found


def strip_image(path):
    ext = os.path.splitext(path)[1].lower()
    with open(path, "rb") as fh:
        data = fh.read()
    before = image_metadata(ext, data)
    if ext == ".png" and data.startswith(PNG_SIG):
        out = PNG_SIG + b"".join(raw for c, raw in png_chunks(data) if c not in PNG_DROP)
    elif ext in (".jpg", ".jpeg") and data.startswith(b"\xff\xd8"):
        out = b"".join(s for m, s in jpeg_segments(data) if not jpeg_drop(m, s))
    elif ext == ".svg":
        text = data.decode("utf-8", "replace")
        for _, rx in SVG_PATTERNS:
            text = rx.sub("", text)
        out = text.encode("utf-8")
    else:
        print("skip   %s  (only PNG, JPEG and SVG can be cleaned; other types are not allowed)" % path)
        return False
    with open(path, "wb") as fh:
        fh.write(out)
    after = image_metadata(ext, out)
    print("clean  %s  removed: %s%s" % (path, ", ".join(before) or "nothing found",
                                        "  STILL HAS: " + ", ".join(after) if after else ""))
    print("       Note: this removes hidden data only. Look at the picture itself for")
    print("       visible names, logos, room signs, screens or student work.")
    return not after


# ------------------------------------------------------------- git sources

class BlobReader(object):
    def __init__(self):
        self.proc = subprocess.Popen(["git", "cat-file", "--batch"],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def read(self, sha):
        self.proc.stdin.write(sha.encode() + b"\n")
        self.proc.stdin.flush()
        header = self.proc.stdout.readline().split()
        if len(header) < 3:
            return None, b""
        size = int(header[2])
        data = self.proc.stdout.read(size)
        self.proc.stdout.read(1)
        return header[1].decode(), data

    def close(self):
        self.proc.stdin.close()
        self.proc.wait()


def twin_in_index():
    """Pre-commit: the twin page counts if it is in the commit being made (the index)."""
    have = set(p.decode("utf-8", "replace") for p in git("ls-files", "-z").split(b"\0") if p)
    return lambda path: path[:-4] + ".html" in have


def twin_in_commits():
    """History: the twin page counts if any commit that holds this PDF path also holds the page."""
    memo = {}

    def has(path):
        if path not in memo:
            twin = path[:-4] + ".html"
            shas = git("log", "--all", "--format=%H", "--", path, check=False).decode().split()
            memo[path] = any(subprocess.call(["git", "cat-file", "-e", "%s:%s" % (sha, twin)],
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
                             for sha in shas)
        return memo[path]
    return has


def staged_files():
    out = git("ls-files", "-s", "-z").split(b"\0")
    reader = BlobReader()
    try:
        for entry in out:
            if not entry:
                continue
            meta, path = entry.split(b"\t", 1)
            mode, sha, _stage = meta.decode().split()
            if mode == "160000":  # submodule
                continue
            _t, data = reader.read(sha)
            yield path.decode("utf-8", "replace"), data
    finally:
        reader.close()


def worktree_files(root):
    if root:
        out = git("ls-files", "-z", "--cached", "--others", "--exclude-standard").split(b"\0")
        for p in out:
            if p:
                full = os.path.join(root, p.decode("utf-8", "replace"))
                if os.path.isfile(full):
                    with open(full, "rb") as fh:
                        yield p.decode("utf-8", "replace"), fh.read()
    else:
        for d, dirs, files in os.walk("."):
            dirs[:] = [x for x in dirs if x != ".git"]
            for f in files:
                full = os.path.join(d, f)
                with open(full, "rb") as fh:
                    yield os.path.relpath(full).replace(os.sep, "/"), fh.read()


def parse_ident(ident):
    m = re.match(r"^(.*?) <(.*?)>", ident)
    return (m.group(1), m.group(2)) if m else (ident, "")


# ---------------------------------------------------------------- commands

def report(scanner, title, show_terms, fix_hint):
    blocks = [f for f in scanner.findings if f.level == "BLOCK"]
    reviews = [f for f in scanner.findings if f.level == "REVIEW"]
    seen = set()
    print("")
    print("=" * 70)
    if blocks:
        print("SCRUB CHECK (%s): BLOCKED, %d problem(s)" % (title, len(blocks)))
    else:
        print("SCRUB CHECK (%s): PASSED" % title)
    print("=" * 70)
    for f in blocks + reviews:
        line = f.render(show_terms)
        if line not in seen:
            seen.add(line)
            print(line)
    if reviews:
        print("")
        print("REVIEW lines do not block. A person should read them and confirm they are")
        print("invented, generic and safe (see SCRUB-CHECKLIST.md, part 3).")
    if blocks:
        print("")
        print(fix_hint)
        print("Private terms are masked; add --show-terms to see them in full.")
        print("If a built-in match is genuinely safe, add the exact text to " + ALLOW_FILE + ".")
    print("")
    return 1 if blocks else 0


def build_scanner(args):
    root = repo_root()
    terms, problem = load_terms(terms_path(args.terms))
    sc = Scanner(terms, load_allow(root))
    if problem:
        sc.add("BLOCK", "setup", problem,
               "every commit is blocked until the private terms file is in place")
    return sc, root


def cmd_pre_commit(args):
    sc, root = build_scanner(args)
    for var, label in (("GIT_AUTHOR_IDENT", "commit author"),
                       ("GIT_COMMITTER_IDENT", "committer")):
        name, email = parse_ident(git("var", var).decode("utf-8", "replace"))
        sc.check_identity(name, email, label)
    sc.twin = twin_in_index()
    for path, data in staged_files():
        sc.scan_file(path, data)
    return report(sc, "files about to be committed", args.show_terms,
                  "Nothing was committed. Fix the lines above, then commit again.")


def cmd_commit_msg(args):
    sc, _ = build_scanner(args)
    with open(args.file, encoding="utf-8", errors="replace") as fh:
        sc.scan_message(fh.read(), "commit message")
    return report(sc, "commit message", args.show_terms,
                  "Nothing was committed. Reword the commit message.")


def cmd_check(args):
    sc, root = build_scanner(args)
    if root:
        os.chdir(root)
    for path, data in worktree_files(root):
        sc.scan_file(path, data)
    return report(sc, "every file in the folder", args.show_terms,
                  "Fix the lines above before committing.")


def cmd_history(args):
    sc, root = build_scanner(args)
    if not root:
        print("Not inside a git repository.")
        return 1
    # Commits already on the live site (origin/main) cannot be changed by a push, so their name, email and
    # message are not re-checked here (Andrew approved 2026-12-11). Everything new is still checked.
    live = set(git("rev-list", "refs/remotes/origin/main", check=False).decode("utf-8", "replace").split())
    log = git("log", "--all", "--format=%H%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x01", check=False)
    for rec in log.decode("utf-8", "replace").split("\x01"):
        parts = rec.strip("\n").split("\x00")
        if len(parts) < 6:
            continue
        sha, an, ae, cn, ce, body = parts
        if sha in live:
            continue
        short = "commit " + sha[:8]
        sc.check_identity(an, ae, short + " author")
        # A pull request merged on github.com is stamped "merged by GitHub" (committer). The author must still be you.
        if (cn, ce.lower()) != ("GitHub", "noreply@github.com"):
            sc.check_identity(cn, ce, short + " committer")
        sc.scan_message(body, short + " message")
    sc.twin = twin_in_commits()
    objs = git("rev-list", "--objects", "--all").decode("utf-8", "replace").splitlines()
    reader = BlobReader()
    done = set()
    try:
        for line in objs:
            sha, _, path = line.partition(" ")
            if not path or sha in done:
                continue
            done.add(sha)
            otype, data = reader.read(sha)
            if otype == "blob":
                sc.scan_file(path, data, label="%s (version %s)" % (path, sha[:8]))
            elif otype == "tree":
                sc.scan_path(path)
    finally:
        reader.close()
    return report(sc, "entire git history", args.show_terms,
                  "Git keeps old versions forever. Do NOT make this repository public.\n"
                  "See SCRUB-CHECKLIST.md part 5, 'If something slips through'.")


def cmd_strip(args):
    ok = True
    for p in args.files:
        ok = strip_image(p) and ok
    return 0 if ok else 1


def cmd_doctor(args):
    problems = []
    root = repo_root()
    path = terms_path(args.terms)
    terms, problem = load_terms(path)
    print("Private terms file: %s" % path)
    if problem:
        problems.append(problem)
    else:
        cats = {}
        for t in terms:
            cats[t.category] = cats.get(t.category, 0) + 1
        for c in EXPECTED_CATEGORIES + OPTIONAL_CATEGORIES:
            n = cats.get(c, 0)
            tag = "ok" if n else ("EMPTY" if c in EXPECTED_CATEGORIES else "empty (optional)")
            print("  [%s] %d entr%s  %s" % (c, n, "y" if n == 1 else "ies", tag))
            if not n and c in EXPECTED_CATEGORIES:
                problems.append("Category [%s] in the terms file has no entries" % c)
    if root:
        hooks = git("config", "--get", "core.hooksPath", check=False).decode().strip()
        print("Git hooks folder: %s" % (hooks or "(not set)"))
        if hooks.replace("\\", "/").rstrip("/") != ".githooks":
            problems.append("Hooks are not switched on. Run: git config core.hooksPath .githooks")
        name = git("config", "--get", "user.name", check=False).decode().strip()
        email = git("config", "--get", "user.email", check=False).decode().strip()
        print("Git name: %s" % (name or "(not set)"))
        print("Git email ends with noreply: %s" % ("yes" if email.lower().endswith(NOREPLY_SUFFIX) else "NO"))
        if name != EXPECTED_AUTHOR_NAME:
            problems.append("Git name should be '%s'" % EXPECTED_AUTHOR_NAME)
        if not email.lower().endswith(NOREPLY_SUFFIX):
            problems.append("Git email should be your GitHub noreply address")
        ignored = subprocess.run(["git", "check-ignore", "-q", "scrub-terms.txt"]).returncode == 0
        if not ignored:
            problems.append(".gitignore is missing the scrub-terms safety entries")
    else:
        problems.append("Not inside a git repository yet")
    print("")
    if problems:
        print("SETUP INCOMPLETE:")
        for p in problems:
            print("  - " + p)
        return 1
    print("SETUP OK. The scrub check will run before every commit and push.")
    return 0


def main(argv):
    import argparse
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Privacy scrub check for this toolkit.")
    ap.add_argument("--terms", help="path to the private terms file")
    ap.add_argument("--show-terms", action="store_true", help="print private terms unmasked")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("doctor")
    sub.add_parser("check")
    sub.add_parser("history")
    sub.add_parser("pre-commit")
    sub.add_parser("pre-push")
    m = sub.add_parser("commit-msg")
    m.add_argument("file")
    s = sub.add_parser("strip")
    s.add_argument("files", nargs="+")
    args = ap.parse_args(argv)
    handlers = {"doctor": cmd_doctor, "check": cmd_check, "history": cmd_history,
                "pre-commit": cmd_pre_commit, "pre-push": cmd_history,
                "commit-msg": cmd_commit_msg, "strip": cmd_strip}
    if not args.cmd:
        ap.print_help()
        return 2
    try:
        return handlers[args.cmd](args)
    except Exception as exc:  # fail closed
        print("SCRUB CHECK could not finish (%s). Treating this as BLOCKED." % exc)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

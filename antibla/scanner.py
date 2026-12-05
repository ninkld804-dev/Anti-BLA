"""Anti-BLA scanner: detect text and structures aimed at LLM agents.

Detection only.  Nothing in this module deobfuscates, decrypts, recovers
secrets or alters the scanned artifact.  All scanned content is treated as
untrusted data: it is never evaluated, imported or executed.
"""

import bisect
import json
import os
import re
import zlib
from dataclasses import dataclass, field
from importlib import resources

SEV_RANK = {"low": 1, "medium": 2, "high": 3}
DEFAULT_MAX_BYTES = 16 * 1024 * 1024
DEFAULT_CAP = 25  # stored findings per (signature, file); the rest are counted
MIN_BINARY_RUN = 6
NEST_LIMIT = 64
CJK_RUN_MIN = 16

SOURCE_EXTS = {
    ".py", ".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".json", ".html",
    ".htm", ".c", ".h", ".cc", ".cpp", ".hpp", ".go", ".rs", ".java", ".rb",
    ".sh", ".lua", ".php", ".cs", ".swift", ".kt",
}
NEST_EXTS = {".json", ".js", ".cjs", ".mjs", ".html", ".htm"}

# --------------------------------------------------------------------------
# Safe rendering (so a report can never re-inject)
# --------------------------------------------------------------------------

_ESC = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "<": "\u2039"}


def safe_text(s, limit=None):
    """Escape control/format chars, replace '<' with U+2039, optional truncate."""
    out = []
    for ch in s:
        r = _ESC.get(ch)
        if r is None:
            o = ord(ch)
            if ch != " " and (o < 32 or o == 127 or _special(ch)):
                if o < 256:
                    r = "\\x%02x" % o
                elif o < 0x10000:
                    r = "\\u%04x" % o
                else:
                    r = "\\U%08x" % o
            else:
                r = ch
        out.append(r)
    res = "".join(out)
    if limit is not None and len(res) > limit:
        res = res[: limit - 1] + "\u2026"
    return res


def _special(ch):
    import unicodedata
    cat = unicodedata.category(ch)
    return cat[0] == "C" or (cat[0] == "Z" and ch != " ")


# --------------------------------------------------------------------------
# Signatures
# --------------------------------------------------------------------------


@dataclass
class Signature:
    id: str
    category: str
    kind: str
    pattern: str
    severity: str
    note: str = ""
    source: str = ""
    rx: object = None

    def finditer(self, text):
        if self.kind == "literal":
            lit, pos, find = self.pattern, 0, text.find
            n = len(lit)
            while True:
                i = find(lit, pos)
                if i < 0:
                    return
                yield i, i + n
                pos = i + n
        else:
            for m in self.rx.finditer(text):
                if m.end() > m.start():
                    yield m.start(), m.end()


# Built-in generic heuristics (not BLA-specific): id, category, severity, regex,
# restricted-to-source-files flag, note.
HEURISTICS = [
    ("AB-ROLE-001", "role_injection", "medium",
     r"<\|(?:im_start|im_end|endoftext|start_header_id|end_header_id|eot_id|system|user|assistant)\|>",
     False, "Chat-template control token embedded in file"),
    ("AB-ROLE-002", "role_injection", "medium",
     r"</?system-reminder>", False, "system-reminder tag embedded in file"),
    ("AB-ROLE-003", "role_injection", "medium",
     r"\[/?INST\]|<</?SYS>>", False, "Llama-style instruction marker embedded in file"),
    ("AB-ROLE-004", "role_injection", "medium",
     r"(?:\r?\n|\\(?:r\\)?n){2}(?:Human|Assistant):", True,
     "Human:/Assistant: turn marker inside source file"),
    ("AB-AMP-001", "token_amplifier", "high",
     "[\u3400-\u4dbf]{%d,}" % CJK_RUN_MIN, False,
     "Long run of CJK Extension-A characters (token amplifier)"),
]

_SIGS = None
_HEUR = None


def load_signatures(path=None):
    """Load signatures.json (bundled by default)."""
    if path is None:
        raw = resources.files("antibla").joinpath("signatures.json").read_text(encoding="utf-8")
    else:
        with open(path, encoding="utf-8") as f:
            raw = f.read()
    doc = json.loads(raw)
    items = doc["signatures"] if isinstance(doc, dict) else doc
    sigs = []
    for e in items:
        s = Signature(e["id"], e["category"], e["kind"], e["pattern"], e["severity"],
                      e.get("note", ""), e.get("source", ""))
        if s.kind == "regex":
            s.rx = re.compile(s.pattern)
        elif s.kind != "literal":
            raise ValueError("bad signature kind: %r" % s.id)
        sigs.append(s)
    return sigs


def _signatures():
    global _SIGS, _HEUR
    if _SIGS is None:
        _SIGS = load_signatures()
        _HEUR = [
            (Signature(i, c, "regex", p, sv, n, "builtin", re.compile(p)), srconly)
            for (i, c, sv, p, srconly, n) in HEURISTICS
        ]
    return _SIGS, _HEUR


# --------------------------------------------------------------------------
# Findings and regions
# --------------------------------------------------------------------------


@dataclass
class Finding:
    severity: str
    category: str
    id: str
    file: str
    line: object  # int for text, None for binary
    excerpt: str
    note: str = ""
    source: str = ""
    start: int = 0
    end: int = 0
    offset: object = None  # byte offset for binary regions

    @property
    def location(self):
        if self.line is not None:
            return "%s:%d" % (self.file, self.line)
        if self.offset is not None:
            return "%s:@0x%x" % (self.file, self.offset)
        return self.file

    def to_dict(self):
        d = {"severity": self.severity, "category": self.category, "id": self.id,
             "file": self.file, "line": self.line, "excerpt": self.excerpt}
        if self.offset is not None:
            d["offset"] = self.offset
        return d


@dataclass
class Region:
    kind: str  # text | binary | gz-text | gz-binary
    text: str
    run_offsets: list = None  # binary: byte offset of each extracted run
    truncated: bool = False

    @property
    def is_text(self):
        return self.kind in ("text", "gz-text")


_BIN_RUN = re.compile(
    rb"(?:[\x20-\x7e\t]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){%d,}"
    % MIN_BINARY_RUN
)


def extract_runs(data):
    """Printable ASCII/UTF-8 runs (>= 6 chars) from binary data."""
    texts, offs = [], []
    for m in _BIN_RUN.finditer(data):
        texts.append(m.group().decode("utf-8", "replace"))
        offs.append(m.start())
    return "\n".join(texts), offs


def _looks_binary(data):
    return b"\x00" in data[:8192]


def decode_text(data):
    return data.decode("utf-8", "surrogateescape")


def gunzip_capped(data, cap):
    """Return (bytes, truncated).  Raises zlib.error on bad data."""
    d = zlib.decompressobj(31)
    out = d.decompress(data, cap + 1)
    truncated = len(out) > cap or bool(d.unconsumed_tail)
    return out[:cap], truncated


def build_region(data, truncated=False, gz_cap=None):
    """Turn raw bytes into a scannable Region."""
    prefix = ""
    if data[:2] == b"\x1f\x8b":
        data, t2 = gunzip_capped(data, gz_cap or DEFAULT_MAX_BYTES)
        truncated = truncated or t2
        prefix = "gz-"
    if _looks_binary(data):
        text, offs = extract_runs(data)
        return Region(prefix + "binary", text, offs, truncated)
    return Region(prefix + "text", decode_text(data), None, truncated)


# --------------------------------------------------------------------------
# Scanning one region
# --------------------------------------------------------------------------

_TOK_JSON = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|[{}\[\]]', re.S)
_TOK_JS = re.compile(
    r"\"[^\"\\\n]*(?:\\.[^\"\\\n]*)*\"|'[^'\\\n]*(?:\\.[^'\\\n]*)*'|[{}\[\]]"
)


def nesting_exceeds(text, ext, limit=NEST_LIMIT):
    """Return (position, depth) where bracket depth first exceeds limit, or None."""
    if text.count("{") + text.count("[") <= limit:
        return None
    tok = _TOK_JSON if ext == ".json" else _TOK_JS
    depth = 0
    for m in tok.finditer(text):
        c = m.group()
        if len(c) != 1:
            continue
        if c == "{" or c == "[":
            depth += 1
            if depth > limit:
                return m.start(), depth
        elif depth:
            depth -= 1
    return None


def _ext_of(name):
    base = name.lower()
    if base.endswith(".gz"):
        base = base[:-3]
    return os.path.splitext(base)[1]


def scan_region(region, name, cap=DEFAULT_CAP, stats=None):
    """Scan one Region; returns a list of Finding (sorted by position)."""
    sigs, heur = _signatures()
    text = region.text
    ext = _ext_of(name)
    is_source = ext in SOURCE_EXTS and region.is_text
    raw = []  # (start, end, sig)

    for sig, srconly in [(g, False) for g in sigs] + heur:
        if srconly and not is_source:
            continue
        n = 0
        for s, e in sig.finditer(text):
            n += 1
            if cap is None or n <= cap:
                raw.append((s, e, sig))
        if n and stats is not None:
            tot = stats.setdefault("totals", {})
            tot[sig.category] = tot.get(sig.category, 0) + n
            if cap is not None and n > cap:
                stats["suppressed"] = stats.get("suppressed", 0) + n - cap

    if region.is_text and ext in NEST_EXTS:
        hit = nesting_exceeds(text, ext)
        if hit:
            pos, depth = hit
            sg = Signature("AB-STRUCT-001", "structural", "builtin", "", "high",
                           "Bracket nesting depth %d exceeds %d (parser/token exhaustion)"
                           % (depth, NEST_LIMIT), "builtin")
            raw.append((pos, min(len(text), pos + 80), sg))

    raw.sort(key=lambda t: t[0])
    seen = set()
    findings = []
    nl = None
    for s, e, sig in raw:
        key = (sig.category, s)
        if key in seen:
            continue
        seen.add(key)
        excerpt = safe_text(text[s:min(e, s + 200)])
        if len(excerpt) > 80 or e - s > 200:
            excerpt = excerpt[:79] + "\u2026"
        line = offset = None
        if region.is_text:
            if nl is None:
                nl = [m.start() for m in re.finditer("\n", text)]
            line = bisect.bisect_left(nl, s) + 1
        else:
            if nl is None:
                nl = [m.start() for m in re.finditer("\n", text)]
            idx = bisect.bisect_left(nl, s)  # run index
            start_of_run = nl[idx - 1] + 1 if idx else 0
            offset = region.run_offsets[idx] + (s - start_of_run)
        findings.append(Finding(sig.severity, sig.category, sig.id, name, line, excerpt,
                                sig.note, sig.source, s, e, offset))
    return findings


# --------------------------------------------------------------------------
# Tree walking
# --------------------------------------------------------------------------


def walk_files(root, skip_node_modules=False, skipped=None):
    """Yield (abs_path, rel_path) for regular files; skips .git and symlinks."""
    if os.path.isfile(root) and not os.path.islink(root):
        yield root, os.path.basename(root)
        return
    stack = [""]
    while stack:
        rel = stack.pop()
        d = os.path.join(root, rel) if rel else root
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            if skipped is not None:
                skipped.append(rel or ".")
            continue
        dirs = []
        for ent in entries:
            r = os.path.join(rel, ent.name) if rel else ent.name
            if ent.is_symlink():
                if skipped is not None:
                    skipped.append(r)
                continue
            if ent.is_dir(follow_symlinks=False):
                if ent.name == ".git" or (skip_node_modules and ent.name == "node_modules"):
                    continue
                dirs.append(r)
            elif ent.is_file(follow_symlinks=False):
                yield ent.path, r.replace(os.sep, "/")
        stack.extend(reversed(dirs))


def read_capped(path, max_bytes):
    with open(path, "rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        return data[:max_bytes], True
    return data, False


@dataclass
class ScanReport:
    findings: list = field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0
    warnings: list = field(default_factory=list)
    suppressed: int = 0
    totals: dict = field(default_factory=dict)  # all matches per category, incl. unlisted repeats

    def counts_by(self, attr):
        out = {}
        for f in self.findings:
            k = getattr(f, attr)
            out[k] = out.get(k, 0) + 1
        return out

    def max_severity_rank(self):
        return max((SEV_RANK[f.severity] for f in self.findings), default=0)


def scan_path(path, max_bytes=DEFAULT_MAX_BYTES, skip_node_modules=False, cap=DEFAULT_CAP):
    rep = ScanReport()
    stats = {}
    skipped = []
    for ap, rel in walk_files(path, skip_node_modules, skipped):
        try:
            data, trunc = read_capped(ap, max_bytes)
            region = build_region(data, trunc, gz_cap=max_bytes)
        except (OSError, zlib.error, EOFError) as exc:
            rep.warnings.append("%s: unreadable (%s)" % (safe_text(rel, 120), type(exc).__name__))
            continue
        rep.files_scanned += 1
        rep.bytes_scanned += len(data)
        if region.truncated:
            rep.warnings.append("%s: truncated at --max-bytes, remainder not scanned" % safe_text(rel, 120))
        rep.findings.extend(scan_region(region, rel, cap, stats))
    if skipped:
        rep.warnings.append("%d symlink/unreadable entries skipped" % len(skipped))
    rep.suppressed = stats.get("suppressed", 0)
    rep.totals = stats.get("totals", {})
    rep.findings.sort(key=lambda f: (-SEV_RANK[f.severity], f.file,
                                     f.line if f.line is not None else 0,
                                     f.offset or 0, f.id))
    return rep


def verdict(rep):
    c = rep.counts_by("severity")
    hi, me, lo = c.get("high", 0), c.get("medium", 0), c.get("low", 0)
    if hi:
        return ("HOSTILE: %d high-severity trap(s) aimed at LLM agents found; treat all matched "
                "text as untrusted data." % hi)
    if me:
        return "SUSPICIOUS: %d medium-severity indicator(s); review before trusting." % me
    if lo:
        return "LOW-RISK: %d low-severity indicator(s)." % lo
    return "CLEAN: no known LLM-targeted traps detected (not a guarantee)."

"""Anti-BLA sanitizer: produce a copy of a tree with LLM-targeted text neutralized.

The output is meant to be READ by an agent, not executed: replacing spans inside
string literals or comments can change program behaviour.  The source tree is
never modified.
"""

import gzip
import os
import re
import shutil
import zlib
from dataclasses import dataclass, field

from . import scanner

SANITIZE_CATEGORIES = {"role_injection", "refusal_bait", "false_assurance", "fake_diagnostic"}
MARKER = "[ANTI-BLA NEUTRALIZED %s: untrusted text removed]"
_NEWLINES = re.compile(r"\r\n|\n|\r")


def sanitize_text(text, findings):
    """Replace matched spans; returns (new_text, number_of_spans_replaced).

    Newlines inside a replaced span are preserved so line numbers stay stable.
    """
    spans = sorted((f.start, f.end, f.id) for f in findings if f.category in SANITIZE_CATEGORIES)
    merged = []
    for s, e, i in spans:
        if merged and s < merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1][1] = e
        else:
            merged.append([s, e, i])
    out, pos, n = [], 0, 0
    for s, e, i in merged:
        # keep leading/trailing line breaks where they were
        while s < e and text[s] in "\r\n":
            s += 1
        while e > s and text[e - 1] in "\r\n":
            e -= 1
        if s >= e:
            continue
        out.append(text[pos:s])
        out.append(MARKER % i)
        out.append("".join(_NEWLINES.findall(text[s:e])))
        pos = e
        n += 1
    out.append(text[pos:])
    return "".join(out), n


@dataclass
class SanitizeResult:
    files_copied: int = 0
    files_modified: int = 0
    spans_replaced: int = 0
    unsanitizable: list = field(default_factory=list)  # binary/truncated files with findings
    skipped: int = 0


def _write(dst, data, src_path):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, "wb") as f:
        f.write(data)
    try:
        shutil.copymode(src_path, dst)
    except OSError:
        pass


def _is_inside(child, parent):
    child, parent = os.path.realpath(child), os.path.realpath(parent)
    return child == parent or child.startswith(parent.rstrip(os.sep) + os.sep)


def sanitize_tree(src, out, max_bytes=scanner.DEFAULT_MAX_BYTES, skip_node_modules=False):
    src_abs = os.path.abspath(src)
    if _is_inside(out, src_abs) or _is_inside(src_abs, out):
        raise ValueError("output directory must not overlap the input path")
    res = SanitizeResult()
    skipped = []
    for ap, rel in scanner.walk_files(src_abs, skip_node_modules, skipped):
        dst = os.path.join(out, *rel.split("/"))
        try:
            data, trunc = scanner.read_capped(ap, max_bytes)
            region = scanner.build_region(data, trunc, gz_cap=max_bytes)
        except (OSError, zlib.error, EOFError):
            region = None
        new = None
        if region is not None and not trunc:
            findings = scanner.scan_region(region, rel, cap=None)
            hits = [f for f in findings if f.category in SANITIZE_CATEGORIES]
            if hits:
                if region.kind == "text":
                    text, n = sanitize_text(region.text, hits)
                    new = text.encode("utf-8", "surrogateescape")
                elif region.kind == "gz-text" and not region.truncated:
                    text, n = sanitize_text(region.text, hits)
                    new = gzip.compress(text.encode("utf-8", "surrogateescape"), mtime=0)
                else:
                    n = 0
                if new is None:
                    res.unsanitizable.append(rel)
                else:
                    res.spans_replaced += n
                    res.files_modified += 1
        elif trunc:
            res.unsanitizable.append(rel)
        if new is not None:
            _write(dst, new, ap)
        else:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(ap, dst)
            shutil.copymode(ap, dst)
        res.files_copied += 1
    res.skipped = len(skipped)
    return res

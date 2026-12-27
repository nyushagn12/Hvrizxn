#!/usr/bin/env python3
"""Static structural audit for Hvrizxn sources.

This catches issues that do not require an iOS SDK:
  * unmatched braces/parens/brackets in ObjC/Swift files
  * duplicate adjacent '} else if (...) {' blocks
  * declarations referenced by the watcher but missing from headers
  * required TweakCore shim names present in project.yml
"""
from pathlib import Path
import re, sys

ROOT = Path(__file__).resolve().parents[1]
OBJC = list(ROOT.glob("Hvrizxn/TweakCore/*.[mh]")) + list(ROOT.glob("Tweaks/*.m"))
SWIFT = list(ROOT.glob("Hvrizxn/**/*.swift"))
errors = []

def strip_strings_and_comments(text: str) -> str:
    # Remove // and /* */ comments and quoted strings for structural counting.
    out = []
    i = 0
    n = len(text)
    state = "code"
    while i < n:
        c = text[i]
        nxt = text[i+1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line"; i += 2; continue
            if c == "/" and nxt == "*":
                state = "block"; i += 2; continue
            if c == '"':
                state = "string"; out.append(' '); i += 1; continue
            if c == "'":
                state = "char"; out.append(' '); i += 1; continue
            out.append(c); i += 1
        elif state == "line":
            if c == "\n":
                state = "code"; out.append(c)
            i += 1
        elif state == "block":
            if c == "*" and nxt == "/":
                state = "code"; i += 2
            else:
                if c == "\n": out.append(c)
                i += 1
        elif state == "string":
            if c == "\\": i += 2; continue
            if c == '"': state = "code"
            i += 1
        elif state == "char":
            if c == "\\": i += 2; continue
            if c == "'": state = "code"
            i += 1
    return "".join(out)

for path in OBJC + SWIFT:
    raw = path.read_text(encoding="utf-8", errors="replace")
    clean = strip_strings_and_comments(raw)
    for open_ch, close_ch, name in [("{","}","braces"),("(",")","parens"),("[","]","brackets")]:
        diff = clean.count(open_ch) - clean.count(close_ch)
        if diff != 0:
            errors.append(f"{path.relative_to(ROOT)}: unbalanced {name} ({diff:+d})")

    lines = raw.splitlines()
    for i in range(1, len(lines)):
        if re.search(r"}\s*else\s+if\s*\(", lines[i]) and lines[i-1].strip() == lines[i].strip():
            errors.append(f"{path.relative_to(ROOT)}:{i+1}: duplicate else-if block")

# Check required TweakCore exports are declared.
watcher = (ROOT / "Hvrizxn/TweakCore/TCWatcher.m").read_text()
headers = "\n".join(p.read_text() for p in (ROOT / "Hvrizxn/TweakCore").glob("*.h"))
for symbol in ["TCAdvancedExecRootEnvironmentStatus", "TCFastExecMetricsSummary",
               "TCSandboxEscapeSelf", "TCAdvancedExecRootCreateSymlink",
               "TCAdvancedExecRootWriteFile", "TCAdvancedExecRootEnsureDirectory",
               "TCAdvancedExecAttemptRealRoot", "TCAdvancedExecRootChainMode"]:
    if symbol in watcher and symbol not in headers:
        errors.append(f"TCWatcher.m references undeclared symbol {symbol}")

# Check configured shims exist.
project = (ROOT / "project.yml").read_text()
for name in re.findall(r"\b(TweakCore(?:PathShim|Compat|Hook|PrefsLoader|RemoteCall))\b", project):
    shim = ROOT / f"Tweaks/{name}.m"
    if not shim.exists():
        errors.append(f"project.yml references missing shim {shim.relative_to(ROOT)}")

if errors:
    print("STATIC AUDIT FAILED")
    for e in errors: print(" -", e)
    sys.exit(1)
print(f"STATIC AUDIT OK ({len(OBJC)+len(SWIFT)} source files checked)")

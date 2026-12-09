#!/usr/bin/env python3
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from string import Template

ROOT = Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/RPCS3/rpcs3"

IMPLEMENTED = "implemented"
PARTIAL = "partial"
STUB = "stub"
MISSING = "missing"
UNUSED = "unused"

CELL = Path("rpcs3") / "Emu" / "Cell"
NID_SUFFIX = bytes.fromhex("6759659904250490566427499489741A")


def generate_nid(name: str) -> str:
    digest = hashlib.sha1(name.encode() + NID_SUFFIX).digest()
    return f"{int.from_bytes(digest[:4], 'little'):08X}"


@dataclass
class Definition:
    name: str
    path: str
    line: int
    body: str


@dataclass
class Syscall:
    number: int
    name: str
    status: str
    flags: list[str] = field(default_factory=list)
    definition: Definition | None = None


@dataclass
class Registration:
    module: str
    nid: str
    name: str
    symbol: str
    is_variable: bool
    path: str
    line: int
    flags: list[str] = field(default_factory=list)
    status: str = IMPLEMENTED
    definition: Definition | None = None


_TOKEN_RE = re.compile(r'//[^\n]*|/\*.*?\*/|R"(\w*)\(.*?\)\1"|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)


def strip_code(text: str) -> str:
    def blank(match: re.Match) -> str:
        token = match[0]
        if token.startswith(("/", "R")):
            return re.sub(r"[^\n]", " ", token)
        return token[0] + " " * (len(token) - 2) + token[-1]
    return _TOKEN_RE.sub(blank, text)


def match_bracket(text: str, start: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
    return len(text)


_DEF_RE = re.compile(r"^[A-Za-z_][^;{}=()#]*?\b(\w+)\s*\(", re.M)
_TAIL_RE = re.compile(r"\s*(?:const\b|noexcept\b|override\b|->\s*[\w:<>,\s\*&]+?(?=\{))*\s*")
_ALIAS_RE = re.compile(r"\bconstexpr\s+auto\s+(\w+)\s*=\s*(\w+)\s*;")


def index_definitions(root: Path, folders: list[Path]) -> dict[str, list[Definition]]:
    index: dict[str, list[Definition]] = {}
    aliases: dict[str, str] = {}
    for folder in folders:
        for path in sorted((root / folder).rglob("*.[ch]*")):
            code = strip_code(path.read_text(encoding="utf-8", errors="replace"))
            rel = path.relative_to(root).as_posix()
            aliases.update(_ALIAS_RE.findall(code))
            if path.suffix != ".cpp":
                continue
            for match in _DEF_RE.finditer(code):
                params_end = match_bracket(code, match.end() - 1, "(", ")")
                tail = _TAIL_RE.match(code, params_end)
                brace = tail.end() if tail else params_end
                if brace >= len(code) or code[brace] != "{":
                    continue
                body = code[brace:match_bracket(code, brace, "{", "}")]
                line = code.count("\n", 0, match.start()) + 1
                index.setdefault(match[1], []).append(Definition(match[1], rel, line, body))
    for alias, target in aliases.items():
        if alias not in index and target in index:
            index[alias] = index[target]
    return index


def pick_definition(index, name: str, prefer: str) -> Definition | None:
    candidates = index.get(name, [])
    for definition in candidates:
        if definition.path == prefer:
            return definition
    for definition in candidates:
        if definition.path.startswith(prefer.rsplit("/", 1)[0]):
            return definition
    return candidates[0] if candidates else None


_LOG_RE = re.compile(r"\b\w+\.(?:todo|fixme|warning|notice|trace|error|fatal|success|always)\s*\(|\bUNIMPLEMENTED_FUNC\s*\(")
_TODO_RE = re.compile(r"\.(?:todo|fixme)\s*\(|\bUNIMPLEMENTED_FUNC\s*\(")
_TRIVIAL_RETURN_RE = re.compile(r"\breturn\s*(?:[\w:]+|\{\s*\}|not_an_error\s*\(\s*[\w:]+\s*\))?\s*;")


def classify(body: str) -> str:
    if not _TODO_RE.search(body):
        return IMPLEMENTED
    rest = body[1:-1]
    while match := _LOG_RE.search(rest):
        end = match_bracket(rest, match.end() - 1, "(", ")")
        rest = rest[:match.start()] + rest[end:]
    rest = _TRIVIAL_RETURN_RE.sub("", rest)
    rest = re.sub(r"[\s;]+", "", rest)
    return STUB if not rest else PARTIAL


_SYSC_ENTRY_RE = re.compile(r"\b(BIND_SYSC|NULL_FUNC)\s*\(\s*(\w+)\s*\)|\b(null_func|uns_func)\b")
_SYSC_FLAGS_RE = re.compile(r"\(0x[0-9A-Fa-f]+\)\s*(.*)$")


def scan_syscalls(root: Path, index) -> list[Syscall]:
    lv2 = root / CELL / "lv2" / "lv2.cpp"
    text = lv2.read_text(encoding="utf-8", errors="replace")
    start = text.index("{", text.index("g_ppu_syscall_table"))
    end = match_bracket(text, start, "{", "}")
    prefer = (CELL / "lv2" / "lv2.cpp").as_posix()

    syscalls = []
    for raw_line in text[start + 1:end - 1].splitlines():
        code, _, comment = raw_line.partition("//")
        entries = list(_SYSC_ENTRY_RE.finditer(code))
        flags = []
        if len(entries) == 1 and (m := _SYSC_FLAGS_RE.search(comment)):
            flags = [f for f in m[1].split() if f.isupper() and f.isalpha()]
        for entry in entries:
            number = len(syscalls)
            if entry[1] == "BIND_SYSC":
                definition = pick_definition(index, entry[2], prefer)
                status = classify(definition.body) if definition else IMPLEMENTED
                syscalls.append(Syscall(number, entry[2], status, flags, definition))
            elif entry[1] == "NULL_FUNC":
                syscalls.append(Syscall(number, entry[2], MISSING, flags))
            else:
                status = UNUSED if entry[3] == "uns_func" else MISSING
                syscalls.append(Syscall(number, "", status, flags))
    if len(syscalls) != 1024:
        raise RuntimeError(f"expected 1024 syscall entries, parsed {len(syscalls)}")
    return syscalls


_REG_RE = re.compile(r"\bREG_(FUNC|FNID|VAR|VNID)\s*\(\s*(\w+)\s*,\s*([^,()]+?)\s*(?:,\s*(\w+)\s*)?\)((?:\s*\.\s*flag\s*\([^)]*\))*)")


def scan_registrations(root: Path, index) -> list[Registration]:
    registrations = []
    for path in sorted((root / CELL / "Modules").glob("*.cpp")):
        raw = path.read_text(encoding="utf-8", errors="replace")
        code = strip_code(raw)
        rel = path.relative_to(root).as_posix()
        for match in _REG_RE.finditer(code):
            kind, module, arg, symbol, flag_text = match.groups()
            arg = raw[match.start(3):match.end(3)].strip()
            if kind in ("FUNC", "VAR"):
                symbol, name, nid = arg, arg, generate_nid(arg)
            elif arg.startswith('"'):
                name = arg.strip('"')
                nid = generate_nid(name)
            else:
                name, nid = symbol, f"{int(arg, 0):08X}"
            flags = re.findall(r"MFF_(\w+)", raw[match.start(5):match.end(5)])
            is_variable = kind in ("VAR", "VNID")
            registration = Registration(module, nid, name, symbol, is_variable, rel,
                                        code.count("\n", 0, match.start()) + 1, flags)
            if not is_variable:
                registration.definition = pick_definition(index, symbol, rel)
                if registration.definition:
                    registration.status = classify(registration.definition.body)
            registrations.append(registration)
    return registrations


def scan_prx_list(root: Path) -> dict[str, bool]:
    text = (root / CELL / "lv2" / "sys_prx.cpp").read_text(encoding="utf-8", errors="replace")
    start = text.index("{", text.index("g_prx_list"))
    body = text[start:match_bracket(text, start, "{", "}")]
    return {name.rsplit("/", 1)[-1]: value == "1"
            for name, value in re.findall(r'\{\s*"([^"]+)"\s*,\s*([01])\s*\}', body)}


def scan_known_nids(root: Path) -> dict[str, str]:
    text = (root / CELL / "PPUFunction.cpp").read_text(encoding="utf-8", errors="replace")
    return {nid.upper().rjust(8, "0"): name
            for nid, name in re.findall(r'case 0x([0-9A-Fa-f]+):\s*return\s*"([^"]+)"', text)}


def git_revision(root: Path) -> tuple[str, str]:
    try:
        out = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%H %cs"],
                             capture_output=True, text=True, check=True).stdout.split()
        return out[0], out[1]
    except (OSError, subprocess.CalledProcessError, IndexError):
        return "", ""


@dataclass
class Rpcs3Source:
    commit: str
    date: str
    syscalls: list[Syscall]
    registrations: list[Registration]
    prx_hle: dict[str, bool]
    known_nids: dict[str, str]


def scan(root: Path) -> Rpcs3Source:
    index = index_definitions(root, [CELL / "Modules", CELL / "lv2"])
    commit, date = git_revision(root)
    return Rpcs3Source(
        commit=commit,
        date=date,
        syscalls=scan_syscalls(root, index),
        registrations=scan_registrations(root, index),
        prx_hle=scan_prx_list(root),
        known_nids=scan_known_nids(root),
    )

STATUS_LABELS = {
    IMPLEMENTED: "Implemented",
    PARTIAL: "Partial",
    STUB: "Stub",
    MISSING: "Missing",
    UNUSED: "Unused",
}
TRACKED = (IMPLEMENTED, PARTIAL, STUB, MISSING)

MODE_HLE = "HLE"
MODE_LLE = "LLE"
MODE_LLE_ONLY = "LLE only"
MODE_HLE_ONLY = "HLE only"
MODE_NOTES = {
    MODE_HLE: "RPCS3 uses its own implementation by default",
    MODE_LLE: "the firmware module is loaded by default (HLE code exists)",
    MODE_LLE_ONLY: "no HLE implementation, the firmware module is always loaded",
    MODE_HLE_ONLY: "implemented in RPCS3 only, not exported by a firmware PRX",
}

TABS = [
    ("index.html", "Overview"),
    ("syscalls.html", "LV2 Syscalls"),
    ("libraries.html", "Libraries"),
    ("prx.html", "Firmware PRX"),
]


@dataclass
class Function:
    nid: str
    name: str
    status: str
    is_variable: bool
    in_firmware: bool
    registration: Registration | None = None


@dataclass
class Library:
    name: str
    prx: list[str] = field(default_factory=list)
    hle_default: bool = False
    functions: dict[str, Function] = field(default_factory=dict)

    @property
    def has_hle(self) -> bool:
        return any(f.registration for f in self.functions.values())

    @property
    def mode(self) -> str:
        if not self.prx:
            return MODE_HLE_ONLY
        if not self.has_hle:
            return MODE_LLE_ONLY
        return MODE_HLE if self.hle_default else MODE_LLE

    @property
    def counts(self) -> Counter:
        return Counter(f.status for f in self.functions.values() if not f.is_variable)

    @property
    def variable_count(self) -> int:
        return sum(1 for f in self.functions.values() if f.is_variable)

    @property
    def slug(self) -> str:
        return re.sub(r"[^\w.-]", "_", self.name)


def load_ghidra(path: Path | None) -> tuple[dict[str, str], dict[int, str]]:
    nids, syscalls = {}, {}
    if not path:
        return nids, syscalls
    for line in (path / "data" / "nids.txt").read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].lower().startswith("0x"):
            nids[f"{int(parts[0], 16):08X}"] = parts[1]
    for line in (path / "data" / "syscall.txt").read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit():
            syscalls[int(parts[0])] = parts[1]
    return nids, syscalls


def build_libraries(source, firmware: dict, nid_names: dict[str, str]) -> dict[str, Library]:
    libraries: dict[str, Library] = {}
    for prx_name, prx in sorted(firmware["prx"].items()):
        for lib_name, exports in prx["libraries"].items():
            library = libraries.setdefault(lib_name, Library(lib_name))
            library.prx.append(prx_name)
            library.hle_default |= source.prx_hle.get(prx_name, False)
            for key, is_variable in (("functions", False), ("variables", True)):
                for nid in exports[key]:
                    library.functions.setdefault(nid, Function(
                        nid, nid_names.get(nid, ""), MISSING, is_variable, True))

    for reg in source.registrations:
        library = libraries.setdefault(reg.module, Library(reg.module))
        existing = library.functions.get(reg.nid)
        if existing and existing.registration:
            continue
        library.functions[reg.nid] = Function(
            reg.nid, reg.name, reg.status if not reg.is_variable else IMPLEMENTED,
            reg.is_variable, bool(existing), reg)
    return libraries


class Site:
    def __init__(self, output: Path, source, firmware_version: str):
        self.output = output
        self.source = source
        self.firmware = firmware_version
        self.layout = Template((ROOT / "templates" / "layout.html").read_text(encoding="utf-8"))
        self.generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def source_link(self, path: str, line: int) -> str:
        ref = self.source.commit or "master"
        short = path.removeprefix("rpcs3/Emu/Cell/")
        return f'<a class="src" href="{REPO_URL}/blob/{ref}/{escape(path)}#L{line}">{escape(short)}:{line}</a>'

    def write(self, name: str, title: str, heading: str, subheading: str, content: str, active: str) -> None:
        depth = name.count("/")
        root = "../" * depth
        tabs = "\n".join(
            f'    <a class="tab{" on" if href == active else ""}" href="{root}{href}">{label}</a>'
            for href, label in TABS)
        commit = self.source.commit
        page = self.layout.substitute(
            title=escape(title), heading=heading, subheading=subheading, content=content.rstrip(),
            root=root, tabs=tabs, firmware=escape(self.firmware), generated=self.generated,
            commit_url=f"{REPO_URL}/commit/{commit}" if commit else REPO_URL,
            commit_short=commit[:8] or "unknown", commit_date=self.source.date or "unknown date")
        target = self.output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(page, encoding="utf-8")


def pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}" if whole else "0.0"


def coverage_text(lib: Library) -> str:
    counts = lib.counts
    total = sum(counts[s] for s in TRACKED)
    if not total:
        return f"{lib.variable_count} var"
    return f"{pct(counts[IMPLEMENTED], total)}% | {total} fn"


def badge(status: str) -> str:
    return f'<span class="st st-{status}">{STATUS_LABELS[status]}</span>'


def mode_badge(mode: str) -> str:
    css = mode.lower().replace(" ", "-")
    return f'<span class="mode mode-{css}" title="{MODE_NOTES[mode]}">{mode}</span>'


def stacked_bar(counts: Counter, total: int) -> str:
    parts = "".join(
        f'<i class="b-{status}" style="width:{pct(counts[status], total)}%"></i>'
        for status in (IMPLEMENTED, PARTIAL, STUB) if counts[status])
    return f'<div class="bar">{parts}</div>'


def filters(counts: Counter, statuses, hidden=()) -> str:
    items = []
    for status in statuses:
        checked = "" if status in hidden else " checked"
        items.append(
            f'<input class="toggle" type="checkbox" id="show-{status}"{checked}>'
            f'<label class="pill" for="show-{status}">{STATUS_LABELS[status]} <b>{counts[status]}</b></label>')
    return '<div class="pills"><span class="pills-label">Show:</span>' + "".join(items) + "</div>"


def tally(counts: Counter, statuses) -> str:
    return "".join(
        f'<div class="kv"><span><i class="dot d-{s}"></i>{STATUS_LABELS[s]}</span><b>{counts[s]}</b></div>'
        for s in statuses)


def summary_box(title: str, counts: Counter, note: str) -> str:
    total = sum(counts[s] for s in TRACKED)
    return f"""<div class="box">
  <h3>{title}</h3>
  <div class="well">
    <div class="big">{pct(counts[IMPLEMENTED], total)}<small>%</small></div>
    {stacked_bar(counts, total)}
    <p class="sub">{counts[IMPLEMENTED]} of {total} fully implemented | {pct(total - counts[MISSING], total)}% present</p>
    {tally(counts, TRACKED)}
    <p class="foot">{note}</p>
  </div>
</div>"""


def library_rows(libraries) -> str:
    rows = []
    for lib in libraries:
        counts = lib.counts
        total = sum(counts[s] for s in TRACKED)
        prx = ", ".join(lib.prx) or "not in firmware"
        if total:
            progress = f'<div class="progress">{stacked_bar(counts, total)}<span>{pct(counts[IMPLEMENTED], total)}%</span></div>'
        else:
            progress = f'<div class="faint">variables only ({lib.variable_count})</div>'
        rows.append(f"""<a class="row cols-lib" href="lib/{lib.slug}.html">
  <div><b>{escape(lib.name)}</b><small>{escape(prx)}</small></div>
  <div>{mode_badge(lib.mode)}</div>
  <div class="num c-{IMPLEMENTED}">{counts[IMPLEMENTED]}</div>
  <div class="num c-{PARTIAL}">{counts[PARTIAL]}</div>
  <div class="num c-{STUB}">{counts[STUB]}</div>
  <div class="num c-{MISSING}">{counts[MISSING]}</div>
  <div class="num">{total}</div>
  {progress}
</a>""")
    return "\n".join(rows)


LIBRARY_HEAD = """<div class="head cols-lib">
  <div>Library</div><div>Default</div>
  <div class="num" title="Implemented">Impl.</div><div class="num" title="Partial">Part.</div>
  <div class="num">Stub</div><div class="num" title="Missing">Miss.</div><div class="num">Total</div>
  <div>Implemented</div>
</div>"""


def page_overview(site: Site, syscalls, libraries) -> None:
    sys_counts = Counter(s.status for s in syscalls)
    hle_libs = [lib for lib in libraries.values() if lib.has_hle]
    hle_counts = sum((lib.counts for lib in hle_libs), Counter())

    fw_libs = [lib for lib in libraries.values() if lib.prx]
    modes = Counter(lib.mode for lib in fw_libs)
    fw_funcs = Counter()
    for lib in fw_libs:
        fw_funcs[lib.mode] += sum(1 for f in lib.functions.values() if f.in_firmware and not f.is_variable)
    fw_total = sum(fw_funcs.values())
    prx_total = len({p for lib in fw_libs for p in lib.prx})
    prx_hle = sum(1 for p in {p for lib in fw_libs for p in lib.prx} if site.source.prx_hle.get(p))

    mode_lines = "".join(
        f'<div class="kv"><span>{mode_badge(m)} libraries</span><b>{modes[m]}</b></div>'
        for m in (MODE_HLE, MODE_LLE, MODE_LLE_ONLY))
    func_lines = "".join(
        f'<div class="kv"><span>Exports in {m} libraries</span><b>{fw_funcs[m]} | {pct(fw_funcs[m], fw_total)}%</b></div>'
        for m in (MODE_HLE, MODE_LLE, MODE_LLE_ONLY))

    firmware_box = f"""<div class="box">
  <h3>Firmware {escape(site.firmware)} | HLE / LLE</h3>
  <div class="well">
    <div class="big">{pct(fw_funcs[MODE_HLE], fw_total)}<small>% HLE</small></div>
    <div class="bar"><i class="b-hle" style="width:{pct(fw_funcs[MODE_HLE], fw_total)}%"></i><i class="b-lle" style="width:{pct(fw_funcs[MODE_LLE], fw_total)}%"></i></div>
    <p class="sub">{fw_total} exported functions in {len(fw_libs)} libraries of {prx_total} PRX ({prx_hle} HLE by default)</p>
    {mode_lines}{func_lines}
    <p class="foot"><a class="blue" href="prx.html">Firmware PRX list</a></p>
  </div>
</div>"""

    default_hle = sorted((lib for lib in hle_libs if lib.mode in (MODE_HLE, MODE_HLE_ONLY)), key=lambda l: l.name.lower())
    content = f"""<div class="boxes">
{summary_box("LV2 Syscalls", sys_counts, f'{sys_counts[UNUSED]} unused slots not counted | <a class="blue" href="syscalls.html">All syscalls</a>')}
{summary_box("HLE Functions", hle_counts, f'{len(hle_libs)} libraries with HLE code | <a class="blue" href="libraries.html">All libraries</a>')}
{firmware_box}
</div>
<section class="panel">
  <h2>Libraries handled by HLE <small>{len(default_hle)} libraries RPCS3 emulates itself by default</small></h2>
  <div class="well">
{LIBRARY_HEAD}
{library_rows(default_hle)}
  </div>
</section>"""
    site.write("index.html", "Overview", "PlayStation®3 System Tracker",
               "LV2 syscall and firmware library coverage of the RPCS3 emulator, generated from its source code.",
               content, "index.html")


def page_syscalls(site: Site, syscalls, ghidra_syscalls) -> None:
    counts = Counter(s.status for s in syscalls)
    rows = []
    for sc in syscalls:
        name = sc.name or ghidra_syscalls.get(sc.number, "")
        alt = ghidra_syscalls.get(sc.number, "")
        sub = f"<small>{escape(alt)}</small>" if alt and alt != name else ""
        name_html = f"<b>{escape(name)}</b>{sub}" if name else '<b class="faint">unknown</b>'
        flags = " ".join(f'<span class="flag">{escape(f)}</span>' for f in sc.flags)
        src = site.source_link(sc.definition.path, sc.definition.line) if sc.definition else ""
        rows.append(f"""<div class="row cols-sys s-{sc.status}" id="sc-{sc.number}">
  <div class="num">{sc.number}</div><div class="mono">0x{sc.number:03X}</div>
  <div>{name_html}</div><div>{badge(sc.status)}</div><div>{flags}</div><div>{src}</div>
</div>""")
    tracked = sum(counts[s] for s in TRACKED)
    content = f"""<section class="panel">
  <h2>LV2 syscall table <small>{tracked} syscalls, {counts[UNUSED]} unused slots</small></h2>
  {filters(counts, TRACKED + (UNUSED,), hidden=(UNUSED,))}
  <div class="well">
<div class="head cols-sys"><div class="num">#</div><div>Hex</div><div>Name</div><div>Status</div><div>Flags</div><div>Source</div></div>
{chr(10).join(rows)}
  </div>
  <p class="hint">Flags come from the comments in <code>lv2.cpp</code>: ROOT and DBG syscalls are only available to privileged or debug processes. Names in grey are from Ps3GhidraScripts.</p>
</section>"""
    site.write("syscalls.html", "LV2 Syscalls", "LV2 Syscalls",
               f"{counts[IMPLEMENTED]} implemented, {counts[PARTIAL]} partial, {counts[STUB]} stubbed and {counts[MISSING]} missing out of {tracked}.",
               content, "syscalls.html")


def page_libraries(site: Site, libraries) -> None:
    sections = []
    for mode in (MODE_HLE, MODE_LLE, MODE_HLE_ONLY, MODE_LLE_ONLY):
        libs = sorted((lib for lib in libraries.values() if lib.mode == mode), key=lambda l: l.name.lower())
        if not libs:
            continue
        sections.append(f"""<section class="panel">
  <h2>{mode_badge(mode)} {len(libs)} libraries <small>{MODE_NOTES[mode]}</small></h2>
  <div class="well">
{LIBRARY_HEAD}
{library_rows(libs)}
  </div>
</section>""")
    site.write("libraries.html", "Libraries", "Firmware Libraries",
               "Every library exported by the firmware or registered by RPCS3, with its HLE function coverage.",
               "\n".join(sections), "libraries.html")


def page_library(site: Site, lib: Library) -> None:
    counts = lib.counts
    total = sum(counts[s] for s in TRACKED)
    funcs = sorted((f for f in lib.functions.values() if not f.is_variable), key=lambda f: (f.name or "~" + f.nid).lower())
    variables = sorted((f for f in lib.functions.values() if f.is_variable), key=lambda f: (f.name or "~" + f.nid).lower())

    def rows(items) -> str:
        out = []
        for f in items:
            reg = f.registration
            notes = [f'<span class="flag">{escape(flag)}</span>' for flag in (reg.flags if reg else [])]
            if reg and not f.in_firmware and lib.prx:
                notes.append(f'<span class="flag" title="Not exported by firmware {escape(site.firmware)}">not in FW</span>')
            if reg and reg.symbol != reg.name:
                notes.append(f'<small>{escape(reg.symbol)}</small>')
            if reg and reg.definition:
                src = site.source_link(reg.definition.path, reg.definition.line)
            elif reg:
                src = site.source_link(reg.path, reg.line)
            else:
                src = ""
            name = f"<b>{escape(f.name)}</b>" if f.name else '<b class="faint">unknown name</b>'
            out.append(f"""<div class="row cols-func s-{f.status}" id="fn-{f.nid}">
  <div class="mono">0x{f.nid}</div><div>{name}</div><div>{badge(f.status)}</div><div>{" ".join(notes)}</div><div>{src}</div>
</div>""")
        return "\n".join(out)

    if total:
        coverage = (f'<div class="big">{pct(counts[IMPLEMENTED], total)}<small>%</small></div>'
                    f"{stacked_bar(counts, total)}{tally(counts, TRACKED)}")
    else:
        coverage = f'<p class="sub">This library exports only variables ({len(variables)}), see below.</p>'
    head = '<div class="head cols-func"><div>NID</div><div>Name</div><div>Status</div><div>Notes</div><div>Source</div></div>'
    prx_list = ", ".join(escape(p) for p in lib.prx) or "none"
    info = f"""<div class="boxes two">
<div class="box">
  <h3>{escape(lib.name)}</h3>
  <div class="well">
    <div class="kv"><span>Firmware PRX</span><b>{prx_list}</b></div>
    <div class="kv"><span>Default mode</span><b>{mode_badge(lib.mode)}</b></div>
    <div class="kv"><span>Functions</span><b>{total}</b></div>
    <div class="kv"><span>Variables</span><b>{len(variables)}</b></div>
    <p class="foot">{MODE_NOTES[lib.mode]}</p>
  </div>
</div>
<div class="box">
  <h3>HLE coverage</h3>
  <div class="well">
    {coverage}
  </div>
</div>
</div>"""
    var_section = ""
    if variables:
        var_section = f"""<section class="panel">
  <h2>Variables <small>{len(variables)}</small></h2>
  <div class="well">
{head}
{rows(variables)}
  </div>
</section>"""
    content = f"""{info}
<section class="panel">
  <h2>Functions <small>{total}</small></h2>
  {filters(counts, TRACKED)}
  <div class="well">
{head}
{rows(funcs)}
  </div>
</section>
{var_section}"""
    site.write(f"lib/{lib.slug}.html", lib.name, escape(lib.name),
               f"HLE coverage: {escape(coverage_text(lib))} | default mode {mode_badge(lib.mode)}",
               content, "libraries.html")


def page_prx(site: Site, firmware: dict, libraries) -> None:
    rows = []
    for prx_name, prx in sorted(firmware["prx"].items()):
        lib_links = []
        for lib_name in prx["libraries"]:
            lib = libraries[lib_name]
            lib_links.append(f'<a class="blue" href="lib/{lib.slug}.html">{escape(lib_name)}</a> '
                             f'<small class="inline">{coverage_text(lib)}</small>')
        if site.source.prx_hle.get(prx_name):
            mode = MODE_HLE
        elif any(libraries[n].has_hle for n in prx["libraries"]):
            mode = MODE_LLE
        else:
            mode = MODE_LLE_ONLY
        rows.append(f"""<div class="row cols-prx">
  <div><b>{escape(prx_name)}</b><small>{escape(prx["module"])} v{escape(prx["version"])} | {escape(prx["path"])}</small></div>
  <div>{mode_badge(mode)}</div>
  <div class="libs">{"<br>".join(lib_links) or '<span class="faint">no exports</span>'}</div>
</div>""")
    content = f"""<section class="panel">
  <h2>Firmware {escape(site.firmware)} PRX modules <small>{len(rows)} files | default load mode taken from <code>g_prx_list</code> in sys_prx.cpp</small></h2>
  <div class="well">
<div class="head cols-prx"><div>File</div><div>Default</div><div>Exported libraries</div></div>
{chr(10).join(rows)}
  </div>
</section>"""
    site.write("prx.html", "Firmware PRX", "Firmware PRX Modules",
               "Which firmware modules RPCS3 loads (LLE) and which it replaces with its own code (HLE).",
               content, "prx.html")


def write_search_index(site: Site, syscalls, ghidra_syscalls, libraries) -> None:
    libs = sorted(libraries.values(), key=lambda l: l.name.lower())
    statuses = list(STATUS_LABELS)
    items = []
    for sc in syscalls:
        if sc.status != UNUSED:
            name = sc.name or ghidra_syscalls.get(sc.number, f"syscall_{sc.number}")
            items.append([name, statuses.index(sc.status), -1, sc.number])
    for index, lib in enumerate(libs):
        for f in lib.functions.values():
            items.append([f.name or "unknown", statuses.index(f.status), index, f.nid])
    data = {
        "statuses": [[s, STATUS_LABELS[s]] for s in statuses],
        "libs": [[lib.name, lib.slug] for lib in libs],
        "items": items,
    }
    payload = json.dumps(data, separators=(",", ":"))
    (site.output / "search-index.js").write_text(f"window.SEARCH_INDEX = {payload};\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rpcs3", type=Path, required=True, help="root of an RPCS3 source checkout")
    parser.add_argument("--ghidra", type=Path, help="root of a Ps3GhidraScripts checkout (extra NID and syscall names)")
    parser.add_argument("--firmware", type=Path, default=ROOT / "data" / "firmware.json", help="output of fw_extract.py")
    parser.add_argument("--output", type=Path, default=ROOT / "site")
    args = parser.parse_args()

    source = scan(args.rpcs3)
    firmware = json.loads(args.firmware.read_text(encoding="utf-8"))
    ghidra_nids, ghidra_syscalls = load_ghidra(args.ghidra)
    libraries = build_libraries(source, firmware, {**ghidra_nids, **source.known_nids})

    if args.output.exists():
        shutil.rmtree(args.output)
    args.output.mkdir(parents=True)
    for asset in ("style.css", "search.js"):
        shutil.copy(ROOT / "static" / asset, args.output / asset)
    (args.output / ".nojekyll").touch()

    site = Site(args.output, source, firmware["firmware"])
    page_overview(site, source.syscalls, libraries)
    page_syscalls(site, source.syscalls, ghidra_syscalls)
    page_libraries(site, libraries)
    page_prx(site, firmware, libraries)
    for lib in libraries.values():
        page_library(site, lib)
    write_search_index(site, source.syscalls, ghidra_syscalls, libraries)

    print(f"{len(libraries) + 4} pages written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

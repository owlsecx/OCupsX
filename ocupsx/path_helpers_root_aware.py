from __future__ import annotations

import re
import stat
from pathlib import Path
from typing import Any, List, Optional, Tuple

from .knowledge_base import _FALSE, _TRUE

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)


def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None


def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)


def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)


def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)


def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)


def is_sticky(p: Path) -> bool:
    try:
        return bool(p.stat().st_mode & stat.S_ISVTX)
    except OSError:
        return False


def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)


class Node:
    """A directive or a block in a CUPS configuration file."""

    __slots__ = ("name", "key", "args", "line", "file", "is_block", "children", "closed", "parent")

    def __init__(self, name: str, args: str, line: int, file: str, is_block: bool = False,
                 parent: Optional["Node"] = None) -> None:
        self.name = name
        self.key = name.lower()
        self.args = args
        self.line = line
        self.file = file
        self.is_block = is_block
        self.children: List["Node"] = []
        self.closed = not is_block
        self.parent = parent

    def directives(self, name: Optional[str] = None) -> List["Node"]:
        k = name.lower() if name else None
        return [c for c in self.children if not c.is_block and (k is None or c.key == k)]

    def blocks(self, name: Optional[str] = None) -> List["Node"]:
        k = name.lower() if name else None
        return [c for c in self.children if c.is_block and (k is None or c.key == k)]

    def last(self, name: str) -> Optional["Node"]:
        d = self.directives(name)
        return d[-1] if d else None

    def get(self, name: str, default: str = "") -> str:
        n = self.last(name)
        return n.args if n is not None else default

    def has(self, name: str) -> bool:
        return self.last(name) is not None

    def walk(self) -> List["Node"]:
        out: List["Node"] = []
        for c in self.children:
            out.append(c)
            if c.is_block:
                out.extend(c.walk())
        return out

    def words(self) -> List[str]:
        return self.args.split()


_BLOCK_OPEN_RE = re.compile(r"^<\s*([A-Za-z][\w-]*)\s*([^>]*?)\s*>\s*$")


_BLOCK_CLOSE_RE = re.compile(r"^</\s*([A-Za-z][\w-]*)\s*>\s*$")


_DIRECTIVE_RE = re.compile(r"^([A-Za-z][\w-]*)(?:\s+(.*?))?\s*$")


def parse_cups(text: str, file: str = "") -> Tuple[Node, List[Tuple[str, int]]]:
    """Parse CUPS configuration text. Returns (root node, [(error, line)])."""
    root = Node("#root", "", 0, file, True)
    root.closed = True
    stack: List[Node] = [root]
    errors: List[Tuple[str, int]] = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _BLOCK_CLOSE_RE.match(line)
        if m:
            k = m.group(1).lower()
            if len(stack) > 1 and stack[-1].key == k:
                stack[-1].closed = True
                stack.pop()
            elif any(n.key == k for n in stack[1:]):
                while len(stack) > 1 and stack[-1].key != k:
                    errors.append(("unclosed <" + stack[-1].name + "> (closed implicitly by </" + m.group(1) + ">)",
                                   stack[-1].line))
                    stack.pop()
                stack[-1].closed = True
                stack.pop()
            else:
                errors.append(("stray </" + m.group(1) + ">", i))
            continue
        m = _BLOCK_OPEN_RE.match(line)
        if m:
            n = Node(m.group(1), m.group(2).strip(), i, file, True, stack[-1])
            stack[-1].children.append(n)
            stack.append(n)
            continue
        if line.startswith("<"):
            errors.append(("malformed block tag: " + line[:60], i))
            continue
        m = _DIRECTIVE_RE.match(line)
        if not m:
            errors.append(("unparsable line: " + line[:60], i))
            continue
        val = (m.group(2) or "").strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        stack[-1].children.append(Node(m.group(1), val, i, file, False, stack[-1]))
    for n in stack[1:]:
        errors.append(("unclosed <" + n.name + ">", n.line))
    return root, errors


def tb(v: Any) -> Optional[bool]:
    s = str(v or "").strip().lower().split()
    if not s:
        return None
    if s[0] in _TRUE:
        return True
    if s[0] in _FALSE:
        return False
    return None


def parse_mode(v: str) -> Optional[int]:
    try:
        return int(str(v).strip(), 8)
    except ValueError:
        return None


_TIME_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_seconds(v: str) -> Optional[int]:
    """CUPS time values: plain seconds or N[smhdw]; Yes/No for PreserveJob*."""
    s = str(v or "").strip().lower()
    if s in _TRUE:
        return -1   # forever
    if s in _FALSE:
        return 0
    m = re.fullmatch(r"(\d+)\s*([smhdw]?)", s)
    if not m:
        return None
    return int(m.group(1)) * _TIME_UNITS[m.group(2)]


_SIZE_UNITS = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}


def parse_size(v: str) -> Optional[int]:
    m = re.fullmatch(r"(\d+)\s*([kmgt]?)b?", str(v or "").strip().lower())
    if not m:
        return None
    return int(m.group(1)) * _SIZE_UNITS[m.group(2)]


def parse_int(v: str) -> Optional[int]:
    try:
        return int(str(v).strip())
    except ValueError:
        return None

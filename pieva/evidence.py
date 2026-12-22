"""Kali Linux terminal-style evidence rendering (PNG) and plain-text evidence files."""
from __future__ import annotations

import os
import re
import unicodedata
from datetime import datetime
from dataclasses import dataclass
from functools import lru_cache
from typing import List, Optional, Sequence, Tuple

from PIL import Image, ImageDraw, ImageFont

from .models import Result, Status

# --------------------------------------------------------------------------- theme (Kali-Dark qterminal)
BG = (35, 37, 46)
TITLE_BG = (44, 46, 56)
MENU_BG = (40, 42, 52)
BORDER = (20, 21, 27)
FG = (230, 230, 230)
DIM = (130, 135, 150)
GREEN = (62, 207, 142)
BLUE = (64, 141, 255)
RED = (255, 75, 75)
YELLOW = (255, 200, 40)
BOX_RED = (255, 40, 40)
BOX_YELLOW = (255, 196, 0)
BOX_GREEN = (40, 205, 95)

FONT_DIRS = ["/usr/share/fonts", "/usr/local/share/fonts", os.path.expanduser("~/.local/share/fonts"),
             os.path.expanduser("~/.fonts"), "/Library/Fonts", "/System/Library/Fonts"]
MONO_CANDIDATES = ["FiraCode-Regular.ttf", "DejaVuSansMono.ttf", "FiraMono-Regular.ttf", "LiberationMono-Regular.ttf",
                   "NotoSansMono-Regular.ttf", "UbuntuMono-R.ttf", "Menlo.ttc", "Courier New.ttf"]
MONO_BOLD = ["FiraCode-Bold.ttf", "DejaVuSansMono-Bold.ttf", "FiraMono-Bold.ttf", "LiberationMono-Bold.ttf",
             "NotoSansMono-Bold.ttf", "UbuntuMono-B.ttf"]
FALLBACKS = ["NotoSansCJK-Regular.ttc", "NotoSansCJKjp-Regular.otf", "NotoSansCJK-Medium.ttc", "NotoSerifCJK-Regular.ttc",
             "DroidSansFallbackFull.ttf", "Symbola.ttf", "unifont.ttf", "unifont.otf", "DejaVuSans.ttf"]

# Windows PowerShell console palette
PS_BG = (12, 12, 12)        # Windows Terminal "Campbell" black
PS_FG = (204, 204, 204)
PS_ICON = (1, 36, 86)
PS_YELLOW = (249, 241, 165)
PS_GRAY = (150, 150, 150)
PS_CYAN = (58, 150, 221)
PS_MONO = ["consola.ttf", "Consolas.ttf", "CascadiaMono.ttf", "CascadiaCode.ttf", "DejaVuSansMono.ttf", "LiberationMono-Regular.ttf",
           "NotoSansMono-Regular.ttf", "FiraMono-Regular.ttf"]
PS_UI = ["segoeui.ttf", "DejaVuSans.ttf", "LiberationSans-Regular.ttf", "NotoSans-Regular.ttf"]

COLS = 118
FONT_SIZE = 15
LINE_H = 20
PAD_X = 16
PAD_Y = 12
TITLE_H = 30
MENU_H = 24
MAX_LINES = 72


@lru_cache(maxsize=None)
def _find_font(names: Tuple[str, ...]) -> Optional[str]:
    index = {}
    for d in FONT_DIRS:
        if not os.path.isdir(d):
            continue
        for root, _, files in os.walk(d):
            for f in files:
                index.setdefault(f, os.path.join(root, f))
    for n in names:
        if n in index:
            return index[n]
    return None


@lru_cache(maxsize=None)
def _cmap(path: str) -> frozenset:
    try:
        from fontTools.ttLib import TTFont, TTCollection
        if path.lower().endswith(".ttc"):
            font = TTCollection(path).fonts[0]
        else:
            font = TTFont(path, lazy=True)
        return frozenset(font.getBestCmap().keys())
    except Exception:
        return frozenset()


@dataclass
class Fonts:
    regular: ImageFont.FreeTypeFont
    bold: ImageFont.FreeTypeFont
    regular_path: str
    fallbacks: List[Tuple[str, ImageFont.FreeTypeFont]]
    cell_w: float

    @classmethod
    @lru_cache(maxsize=2)
    def load(cls, style: str = "kali") -> "Fonts":
        if style == "powershell":
            rp = _find_font(tuple(PS_MONO)) or _find_font(tuple(MONO_CANDIDATES))
            bp = rp
        else:
            rp = _find_font(tuple(MONO_CANDIDATES))
            bp = _find_font(tuple(MONO_BOLD)) or rp
        if rp:
            reg = ImageFont.truetype(rp, FONT_SIZE)
            bold = ImageFont.truetype(bp, FONT_SIZE)
        else:  # pragma: no cover
            reg = bold = ImageFont.load_default()
            rp = ""
        fbs = []
        for n in FALLBACKS:
            p = _find_font((n,))
            if p:
                try:
                    fbs.append((p, ImageFont.truetype(p, FONT_SIZE)))
                except OSError:
                    pass
        cell = reg.getlength("M") if hasattr(reg, "getlength") else 9
        return cls(reg, bold, rp, fbs, cell)

    def pick(self, ch: str, bold: bool = False):
        cp = ord(ch)
        if not self.regular_path or cp < 0x2500 or cp in _cmap(self.regular_path):
            return self.bold if bold else self.regular
        for p, f in self.fallbacks:
            if cp in _cmap(p):
                return f
        return None


def char_cells(ch: str) -> int:
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


# --------------------------------------------------------------------------- line model
Seg = Tuple[str, Tuple[int, int, int], bool]  # text, color, bold


@dataclass
class Line:
    segs: List[Seg]
    hl: Optional[str] = None  # "red" / "yellow"

    @property
    def text(self) -> str:
        return "".join(s for s, _, _ in self.segs)


def prompt_lines(user: str, host: str, cwd: str = "~", root: bool = False) -> List[Line]:
    lc = BLUE if root else GREEN
    uc = RED if root else BLUE
    sym = "#" if root else "$"
    return [
        Line([("┌──(", lc, False), (f"{user}㉿{host}", uc, True), (")-[", lc, False), (cwd, FG, True), ("]", lc, False)]),
        Line([("└─", lc, False), (sym, uc, True), (" ", FG, False)]),
    ]


ANSI_SGR = re.compile(r"\x1b\[([0-9;]*)m")
ANSI_OTHER = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-ln-~]|\x1b\][^\x07]*\x07|\r")
ANSI_COLORS = {30: (90, 94, 110), 31: (237, 85, 85), 32: (86, 204, 120), 33: (230, 195, 75), 34: (70, 150, 255),
               35: (200, 120, 225), 36: (80, 200, 215), 37: (225, 225, 225), 90: (130, 135, 150), 91: (255, 110, 110),
               92: (120, 230, 150), 93: (255, 220, 100), 94: (110, 170, 255), 95: (225, 150, 245), 96: (120, 225, 240),
               97: (250, 250, 250)}
GREP_RED = (255, 70, 70)
OUT_MAX = 40   # output lines that fit on one screen before a tester would filter with grep


def ansi_lines(text: str, fg=FG) -> List[List[Seg]]:
    """Parse SGR colour codes into per-line segments (what the real terminal would show)."""
    text = ANSI_OTHER.sub("", text.expandtabs(8))
    lines: List[List[Seg]] = [[]]
    color, bold = fg, False
    pos = 0
    for m in list(ANSI_SGR.finditer(text)) + [None]:
        chunk = text[pos:m.start()] if m else text[pos:]
        parts = chunk.split("\n")
        for k, part in enumerate(parts):
            if k:
                lines.append([])
            if part:
                lines[-1].append((part, color, bold))
        if not m:
            break
        pos = m.end()
        codes = [int(c) for c in m.group(1).split(";") if c.isdigit()] or [0]
        i = 0
        while i < len(codes):
            c = codes[i]
            if c == 0:
                color, bold = fg, False
            elif c == 1:
                bold = True
            elif c == 22:
                bold = False
            elif c == 39:
                color = fg
            elif c in ANSI_COLORS:
                color = ANSI_COLORS[c]
            elif c == 38 and i + 2 < len(codes) and codes[i + 1] == 5:
                n = codes[i + 2]
                color = ANSI_COLORS.get(30 + n if n < 8 else 82 + n, FG) if n < 16 else FG
                i += 2
            i += 1
    while lines and not "".join(t for t, _, _ in lines[-1]).strip():
        lines.pop()
    return lines


def _plain(segs: Sequence[Seg]) -> str:
    return "".join(t for t, _, _ in segs)


def _wrap_segs(segs: Sequence[Seg], width: int) -> List[List[Seg]]:
    out: List[List[Seg]] = [[]]
    col = 0
    for text, color, bold in segs:
        for ch in text:
            if col >= width:
                out.append([])
                col = 0
            if out[-1] and out[-1][-1][1] == color and out[-1][-1][2] == bold:
                t, c, b = out[-1][-1]
                out[-1][-1] = (t + ch, c, b)
            else:
                out[-1].append((ch, color, bold))
            col += 1
    return out


def _highlight_tokens(segs: Sequence[Seg], tokens: Sequence[str]) -> List[Seg]:
    """Colour grep matches bold red, like Kali's grep --color=auto."""
    chars = [(ch, c, b) for t, c, b in segs for ch in t]
    low = "".join(ch for ch, _, _ in chars).lower()
    for tok in tokens:
        tl = tok.lower()
        start = low.find(tl)
        while tl and start != -1:
            for k in range(start, start + len(tl)):
                chars[k] = (chars[k][0], GREP_RED, True)
            start = low.find(tl, start + len(tl))
    out: List[Seg] = []
    for ch, c, b in chars:
        if out and out[-1][1] == c and out[-1][2] == b:
            out[-1] = (out[-1][0] + ch, c, b)
        else:
            out.append((ch, c, b))
    return out


def _token_for(line: str, marks: Sequence[re.Pattern]) -> str:
    words_re = re.compile(r"[A-Za-z0-9][\w.@/+-]*[A-Za-z0-9]")
    for m in marks:
        mm = m.search(line)
        if mm:
            words = [w for w in words_re.findall(mm.group(0)) if len(w) >= 3]
            if words:
                return max(reversed(words), key=len)
    words = [w for w in words_re.findall(line) if len(w) >= 3]
    return max(words, key=len) if words else line.strip()[:20]


def natural_view(cmd: str, rows: List[List[Seg]], marks: Sequence[re.Pattern], style: str = "kali"):
    """Long output -> filter the way a tester would: `| grep -iE 'a|b'` / `| Select-String -Pattern 'a','b'`."""
    if len(rows) <= OUT_MAX:
        return cmd, rows, []
    plain = [_plain(r) for r in rows]
    hits = [i for i, l in enumerate(plain) if l.strip() and any(m.search(l) for m in marks)]
    if not hits:
        tail = f" | Select-Object -First {OUT_MAX}" if style == "powershell" else f" | head -n {OUT_MAX}"
        return f"{cmd}{tail}", rows[:OUT_MAX], []
    tokens: List[str] = []
    for i in hits:
        if any(t.lower() in plain[i].lower() for t in tokens):
            continue
        tokens.append(_token_for(plain[i], marks))
        if len(tokens) >= 6:
            break
    shown = [i for i, l in enumerate(plain) if any(t.lower() in l.lower() for t in tokens)]
    for i in hits:  # never lose a proof line
        if i not in shown:
            shown.append(i)
    shown.sort()
    if style == "powershell":
        new_cmd = f"{cmd} | Select-String -Pattern " + ",".join("'" + t.replace("'", "''") + "'" for t in tokens)
    else:
        pattern = "|".join(tokens).replace("'", "'\\''")
        new_cmd = f"{cmd} | grep -iE '{pattern}'"
    if len(shown) > OUT_MAX:
        keep = sorted(set(hits[:OUT_MAX]) | set(shown[:max(0, OUT_MAX - len(hits))]))[:OUT_MAX]
        shown = keep
        new_cmd += f" | Select-Object -First {OUT_MAX}" if style == "powershell" else f" | head -n {OUT_MAX}"
    if style == "powershell":
        return new_cmd, [rows[i] for i in shown], tokens
    return new_cmd, [_highlight_tokens(rows[i], tokens) for i in shown], tokens


def ps_prompt(user: str) -> str:
    return f"PS C:\\Users\\{user}> "


def ps_command_segs(user: str, cmd: str) -> List[Seg]:
    """PSReadLine-like colouring: command names yellow, -parameters gray, 'strings' cyan."""
    segs: List[Seg] = [(ps_prompt(user), PS_FG, False)]
    expect_cmd = True
    for tok in re.findall(r"'[^']*'|\"[^\"]*\"|\S+|\s+", cmd):
        color = PS_FG
        if tok.isspace():
            pass
        elif tok in ("|", ";"):
            expect_cmd = True
        elif expect_cmd:
            color, expect_cmd = PS_YELLOW, False
        elif tok.startswith("-"):
            color = PS_GRAY
        elif tok[0] in "'\"":
            color = PS_CYAN
        segs.append((tok, color, False))
    return segs


def _marks_for(result: Result, step: int, kind: str, only_key: Optional[str]) -> List[re.Pattern]:
    out = []
    for m in result.marks:
        s, pat, key, k = m
        if k == kind and (s == -1 or s == step) and (only_key is None or key == only_key):
            out.append(re.compile(pat, re.I | re.M))
    return out


def shown_steps(result: Result, only_key: Optional[str] = None, safe_test: Optional[dict] = None) -> List[int]:
    idxs = list(range(len(result.steps or [])))
    if safe_test is not None:
        st_idx = safe_test.get("step", -1)
        if 0 <= st_idx < len(idxs):
            idxs = [st_idx]
    elif only_key:
        used = {m[0] for m in result.marks if m[2] == only_key}
        if -1 not in used and used:
            idxs = [i for i in idxs if i in used]
    return idxs


def shot_time(result: Result, only_key: Optional[str] = None, safe_test: Optional[dict] = None) -> datetime:
    """Moment the screenshot is 'taken': when the last displayed command finished."""
    stamps = []
    for i in shown_steps(result, only_key, safe_test):
        ts = getattr(result.steps[i], "ts", "")
        if ts:
            try:
                stamps.append(datetime.fromisoformat(ts))
            except ValueError:
                pass
    return max(stamps) if stamps else datetime.now().astimezone()


def build_lines(result: Result, user: str, host: str, root: bool, only_key: Optional[str] = None,
                safe_test: Optional[dict] = None, style: str = "kali") -> List[Line]:
    ps = style == "powershell"
    fg = PS_FG if ps else FG
    idxs = shown_steps(result, only_key, safe_test)
    greens: List[re.Pattern] = []
    if safe_test is not None:
        greens = [re.compile(p, re.I | re.M) for p in safe_test.get("safe", [])]
    lines: List[Line] = []
    for si in idxs:
        st = result.steps[si]
        if safe_test is not None:
            reds, yels = greens, []
        else:
            reds = _marks_for(result, si, "red", only_key)
            yels = _marks_for(result, si, "yellow", only_key)
        raw = getattr(st, "ansi", "") or st.output
        rows = ansi_lines(raw, fg) if raw else []
        cmd, rows, _ = natural_view(st.cmd, rows, reds + yels, style)
        if ps:
            for cr in (_wrap_segs(ps_command_segs(user, cmd), COLS) or [[]]):
                lines.append(Line(cr))
        else:
            p = prompt_lines(user, host, root=root)
            lines.append(p[0])
            cmd_rows = _wrap_segs([(cmd, FG, False)], COLS - 4) or [[]]
            p[1].segs.extend(cmd_rows[0])
            lines.append(p[1])
            for cr in cmd_rows[1:]:
                lines.append(Line(cr))
        for row in rows:
            text = _plain(row)
            hl = None
            if text.strip():
                if any(m.search(text) for m in reds):
                    hl = "green" if safe_test is not None else "red"
                elif any(m.search(text) for m in yels):
                    hl = "yellow"
            for piece in (_wrap_segs(row, COLS) if row else [[]]):
                lines.append(Line(piece, hl))
    if ps:
        lines.append(Line([(ps_prompt(user), PS_FG, False), ("▁", PS_FG, False)]))
        return lines
    p = prompt_lines(user, host, root=root)
    lines.append(p[0])
    p[1].segs.append(("█", FG, False))
    lines.append(p[1])
    return lines


# --------------------------------------------------------------------------- drawing
def _draw_text(draw: ImageDraw.ImageDraw, fonts: Fonts, x0: float, y: float, segs: Sequence[Seg]) -> float:
    col = 0
    for text, color, bold in segs:
        for ch in text:
            f = fonts.pick(ch, bold)
            if f is None:
                ch, f = "@", (fonts.bold if bold else fonts.regular)
            x = x0 + col * fonts.cell_w
            if ch == "█":
                draw.rectangle([x, y + 2, x + fonts.cell_w - 1, y + LINE_H - 3], fill=color)
            elif ch == "▁":
                draw.rectangle([x, y + LINE_H - 4, x + fonts.cell_w - 1, y + LINE_H - 2], fill=color)
            elif ch != " ":
                draw.text((x, y + 1), ch, font=f, fill=color)
            col += char_cells(ch)
    return col


PANEL_H = 26
PANEL_BG = (24, 25, 32)
PANEL_FG = (225, 228, 235)
DEFAULT_CLOCK = "%H:%M"


def draw_panel(img: Image.Image, fonts: "Fonts", when: datetime, title: str, clock_fmt: str) -> Image.Image:
    """Thin top bar with only the clock (time the command finished), like the corner of the Kali panel."""
    w, h = img.size
    out = Image.new("RGB", (w, h + PANEL_H), PANEL_BG)
    out.paste(img, (0, PANEL_H))
    d = ImageDraw.Draw(out)
    clock = when.strftime(clock_fmt)
    cw = d.textlength(clock, font=fonts.bold)
    d.text((w - cw - 16, (PANEL_H - FONT_SIZE) // 2 - 1), clock, font=fonts.bold, fill=PANEL_FG)
    d.line([0, PANEL_H - 1, w, PANEL_H - 1], fill=(12, 12, 16))
    return out


def render_png(result: Result, path: str, user: str = "kali", host: str = "kali", root: bool = False,
               badge: bool = True, only_key: Optional[str] = None, safe_test: Optional[dict] = None,
               clock: str = DEFAULT_CLOCK, style: str = "kali") -> str:
    if style == "powershell":
        return render_png_powershell(result, path, user, host, root, only_key, safe_test, clock)
    fonts = Fonts.load()
    lines = build_lines(result, user, host, root, only_key, safe_test)
    width = int(PAD_X * 2 + COLS * fonts.cell_w)
    height = TITLE_H + MENU_H + PAD_Y * 2 + LINE_H * len(lines)
    img = Image.new("RGB", (width + 2, height + 2), BORDER)
    d = ImageDraw.Draw(img)
    d.rectangle([1, 1, width, height], fill=BG)
    # title bar
    d.rectangle([1, 1, width, TITLE_H], fill=TITLE_BG)
    title = f"{user}@{host}: ~"
    tw = d.textlength(title, font=fonts.bold)
    d.text(((width - tw) / 2, 7), title, font=fonts.bold, fill=(220, 220, 225))
    # window icon (left) and controls (right)
    d.rounded_rectangle([10, 8, 26, 22], radius=3, outline=(160, 165, 180), width=2)
    d.line([14, 13, 17, 15], fill=(160, 165, 180), width=2)
    d.line([14, 17, 17, 15], fill=(160, 165, 180), width=2)
    cx = width - 20
    d.line([cx - 5, 10, cx + 5, 20], fill=(210, 210, 215), width=2)
    d.line([cx - 5, 20, cx + 5, 10], fill=(210, 210, 215), width=2)
    cx -= 30
    d.rectangle([cx - 5, 10, cx + 5, 20], outline=(210, 210, 215), width=2)
    cx -= 30
    d.line([cx - 5, 19, cx + 5, 19], fill=(210, 210, 215), width=2)
    # menu bar
    d.rectangle([1, TITLE_H, width, TITLE_H + MENU_H], fill=MENU_BG)
    mx = 12
    for item in ("File", "Actions", "Edit", "View", "Help"):
        d.text((mx, TITLE_H + 4), item, font=fonts.regular, fill=(200, 200, 205))
        mx += d.textlength(item, font=fonts.regular) + 22
    top = TITLE_H + MENU_H + PAD_Y
    # highlight boxes (group consecutive lines)
    i = 0
    while i < len(lines):
        if lines[i].hl:
            kind = lines[i].hl
            j = i
            while j + 1 < len(lines) and lines[j + 1].hl == kind:
                j += 1
            cols = max(sum(char_cells(c) for c in l.text.rstrip()) for l in lines[i:j + 1])
            x1 = PAD_X - 5
            x2 = PAD_X + min(COLS, cols) * fonts.cell_w + 5
            y1 = top + i * LINE_H - 1
            y2 = top + (j + 1) * LINE_H + 1
            color = {"red": BOX_RED, "yellow": BOX_YELLOW, "green": BOX_GREEN}[kind]
            d.rectangle([x1, y1, x2, y2], outline=color, width=3)
            i = j + 1
        else:
            i += 1
    for n, ln in enumerate(lines):
        _draw_text(d, fonts, PAD_X, top + n * LINE_H, ln.segs)
    manual = False if safe_test is not None else (
        any(i.manual for i in result.issues if i.key == only_key) if only_key else result.status == Status.MANUAL)
    if badge and manual:
        txt = " MANUAL VERIFICATION "
        bw = d.textlength(txt, font=fonts.bold) + 10
        bx, by = width - bw - 14, TITLE_H + MENU_H + 8
        d.rounded_rectangle([bx, by, bx + bw, by + 24], radius=5, fill=YELLOW)
        d.text((bx + 5, by + 3), txt, font=fonts.bold, fill=(20, 20, 20))
    if clock:
        img = draw_panel(img, fonts, shot_time(result, only_key, safe_test), title, clock)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    img.save(path, optimize=True)
    return path


def _group_boxes(d, lines, top, cell_w):
    i = 0
    while i < len(lines):
        if lines[i].hl:
            kind = lines[i].hl
            j = i
            while j + 1 < len(lines) and lines[j + 1].hl == kind:
                j += 1
            cols = max(sum(char_cells(c) for c in l.text.rstrip()) for l in lines[i:j + 1])
            color = {"red": BOX_RED, "yellow": BOX_YELLOW, "green": BOX_GREEN}[kind]
            d.rectangle([PAD_X - 5, top + i * LINE_H - 1, PAD_X + min(COLS, cols) * cell_w + 5, top + (j + 1) * LINE_H + 1],
                        outline=color, width=3)
            i = j + 1
        else:
            i += 1


def render_png_powershell(result: Result, path: str, user: str, host: str, root: bool, only_key: Optional[str],
                          safe_test: Optional[dict], clock: str) -> str:
    """Windows PowerShell console look: white title bar, blue console, taskbar clock (bottom right)."""
    fonts = Fonts.load("powershell")
    lines = build_lines(result, user, host, root, only_key, safe_test, style="powershell")
    ui_path = _find_font(tuple(PS_UI))
    ui = ImageFont.truetype(ui_path, 12) if ui_path else fonts.regular
    title_h, task_h = 30, 30 if clock else 0
    width = int(PAD_X * 2 + COLS * fonts.cell_w)
    height = title_h + PAD_Y * 2 + LINE_H * len(lines) + task_h
    img = Image.new("RGB", (width, height), PS_BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, width, title_h], fill=(255, 255, 255))
    d.rectangle([9, 8, 25, 22], fill=PS_ICON)
    d.text((11, 8), ">_", font=ui, fill=(255, 255, 255))
    title = "Administrator: Windows PowerShell" if root else "Windows PowerShell"
    d.text((34, 8), title, font=ui, fill=(0, 0, 0))
    c = (40, 40, 40)
    x = width - 30
    d.line([x - 5, 10, x + 5, 20], fill=c, width=1)
    d.line([x - 5, 20, x + 5, 10], fill=c, width=1)
    x -= 46
    d.rectangle([x - 5, 10, x + 5, 20], outline=c, width=1)
    x -= 46
    d.line([x - 5, 15, x + 5, 15], fill=c, width=1)
    top = title_h + PAD_Y
    _group_boxes(d, lines, top, fonts.cell_w)
    for n, ln in enumerate(lines):
        _draw_text(d, fonts, PAD_X, top + n * LINE_H, ln.segs)
    if clock:
        tb = height - task_h
        d.rectangle([0, tb, width, height], fill=(32, 32, 32))
        txt = shot_time(result, only_key, safe_test).strftime(clock)
        tw = d.textlength(txt, font=ui)
        d.text((width - tw - 14, tb + 8), txt, font=ui, fill=(255, 255, 255))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    img.save(path, optimize=True)
    return path


def write_txt(result: Result, path: str, user: str = "kali", host: str = "kali", root: bool = False,
              clock: str = DEFAULT_CLOCK, style: str = "kali") -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    sym = "#" if root else "$"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"# PieVa evidence | check={result.check} target={result.label} status={result.status.value}\n")
        for iss in result.issues:
            extra = "; ".join(result.details.get(iss.key, []))
            fh.write(f"# [{iss.severity}] {iss.title}{(' :: ' + extra) if extra else ''}\n")
        for n in result.notes:
            fh.write(f"# note: {n}\n")
        if result.error:
            fh.write(f"# error: {result.error}\n")
        fh.write("\n")
        for st in result.steps:
            when = getattr(st, "started", "") or getattr(st, "ts", "")
            if when:
                fh.write(f"# executed: {when.replace('T', ' ')}  finished: {getattr(st, 'ts', '').replace('T', ' ')}\n")
            if style == "powershell":
                fh.write(f"{ps_prompt(user)}{st.cmd}\n{st.output}\n\n")
            else:
                fh.write(f"┌──({user}㉿{host})-[~]\n└─{sym} {st.cmd}\n{st.output}\n\n")
    return path

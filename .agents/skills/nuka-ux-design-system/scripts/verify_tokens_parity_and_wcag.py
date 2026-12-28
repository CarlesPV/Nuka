#!/usr/bin/env python3
"""Verify 1:1 token parity (tokens.json <-> nuka_tokens.dart), byte-identical Flutter
token copy, WCAG 2.2 contrast across all surfaces (incl. surface2 and controlBorder),
nuka_mascot_state_machine.json schema, SVG icon count, design/ HTML CSP, and
zero forbidden Unicode (U+2014, U+2013, U+2713, emojis) incl. client_flutter/lib/l10n/*.arb.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

EXPECTED_BLOCKING_STATES = {
    "offline",
    "error",
    "listening",
    "speaking",
    "thinking",
    "waiting_approval",
    "shiny",
}

EXPECTED_SERVER_STATES = {
    "0": "idle",
    "1": "listening",
    "2": "thinking",
    "3": "speaking",
    "4": "happy",
    "5": "waiting_approval",
    "6": "offline",
    "7": "sleeping",
    "8": "error",
}

MASCOT_FX_KEY_MAP = {
    "listenArcs": "fxListen",
    "thinkB1": "fxThink1",
    "thinkB2": "fxThink2",
    "thinkCloud": "fxThink3",
    "sleepZzz": "fxZzz",
    "petHearts": "fxPet",
    "shinySparkles": "fxShiny",
}

FORBIDDEN_CHARS = {
    "\u2014": "U+2014 (em-dash)",
    "\u2013": "U+2013 (en-dash)",
    "\u2713": "U+2713 (check mark)",
}

EMOJI_RE = re.compile(
    "["
    "\U0001F000-\U0001FAFF"
    "\U00002600-\U000027BF"
    "\U00002300-\U000023FF"
    "\U00002B50-\U00002B55"
    "\U0000FE0F"
    "\U0000200D"
    "]"
)

DART_HEX_RE = re.compile(
    r"static\s+const\s+Color\s+(\w+)\s*=\s*Color\(0x([0-9A-Fa-f]{8})\);"
)
DART_RGBO_RE = re.compile(
    r"static\s+const\s+Color\s+(\w+)\s*=\s*Color\.fromRGBO\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([0-9]*\.?[0-9]+)\s*\);"
)
DART_ALIAS_RE = re.compile(
    r"static\s+const\s+Color\s+(\w+)\s*=\s*(\w+)\s*;"
)
CSS_RGBA_RE = re.compile(
    r"^rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([0-9]*\.?[0-9]+)\s*\)$",
    re.IGNORECASE,
)
EXPECTED_DART_ALIASES = {
    "amber": "lightWarnFg",
    "rose": "lightDangerFg",
    "emerald": "lightOkFg",
}
CSP_RE = re.compile(
    r'<meta[^>]+http-equiv=["\']Content-Security-Policy["\'][^>]+content=(?P<q>["\'])(?P<val>.*?)(?P=q)',
    re.IGNORECASE | re.DOTALL,
)


def normalize_rgba(r: int | str, g: int | str, b: int | str, a: float | str) -> str:
    af = f"{float(a):.4f}".rstrip("0").rstrip(".") or "0"
    return f"rgba({int(r)},{int(g)},{int(b)},{af})"


def normalize_json_color(val: str) -> str | None:
    s = val.strip()
    if s.startswith("#") and len(s) in (4, 7):
        if len(s) == 4:
            return "#" + "".join(c * 2 for c in s[1:]).upper()
        return s.upper()
    m = CSS_RGBA_RE.match(s)
    if m:
        return normalize_rgba(m.group(1), m.group(2), m.group(3), m.group(4))
    return None


def _parse_rgb_tuple(color_str: str) -> tuple[int, int, int, float]:
    s = color_str.strip()
    if s.startswith("#"):
        h = s.lstrip("#")
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0
    m = CSS_RGBA_RE.match(s)
    if m:
        return int(m.group(1)), int(m.group(2)), int(m.group(3)), float(m.group(4))
    raise ValueError(f"Unsupported color format: {color_str!r}")


def composite_over(fg_str: str, bg_hex: str) -> str:
    """Alpha-composite an rgba/hex color over an opaque hex background."""
    fr, fg, fb, fa = _parse_rgb_tuple(fg_str)
    if fa >= 1.0:
        return f"#{fr:02X}{fg:02X}{fb:02X}"
    br, bg, bb, _ = _parse_rgb_tuple(bg_hex)
    r = round(fr * fa + br * (1.0 - fa))
    g = round(fg * fa + bg * (1.0 - fa))
    b = round(fb * fa + bb * (1.0 - fa))
    return f"#{r:02X}{g:02X}{b:02X}"


def rel_luminance(hex_rgb: str) -> float:
    h = hex_rgb.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def lin(c: float) -> float:
        # IEC 61966-2-1 / WCAG 2.x exact threshold 0.04045
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def contrast_ratio(hex1: str, hex2: str) -> float:
    l1, l2 = rel_luminance(hex1), rel_luminance(hex2)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def cap_first(name: str) -> str:
    return name[0].upper() + name[1:] if name else name


def parse_dart_colors(dart_path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Return (direct_colors, aliases) parsed from nuka_tokens.dart."""
    colors: dict[str, str] = {}
    aliases: dict[str, str] = {}
    text = dart_path.read_text(encoding="utf-8")
    for name, argb in DART_HEX_RE.findall(text):
        colors[name] = f"#{argb[2:].upper()}"
    for name, r, g, b, a in DART_RGBO_RE.findall(text):
        colors[name] = normalize_rgba(r, g, b, a)
    for name, target in DART_ALIAS_RE.findall(text):
        aliases[name] = target
    return colors, aliases


def check_tokens_parity_and_wcag(repo_root: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    tokens_path = repo_root / "assets" / "branding_v3" / "tokens.json"
    dart_path = repo_root / "assets" / "branding_v3" / "nuka_tokens.dart"
    if not tokens_path.is_file() or not dart_path.is_file():
        errors.append("ERROR: missing assets/branding_v3/tokens.json or nuka_tokens.dart")
        return errors, notes

    tokens = json.loads(tokens_path.read_text(encoding="utf-8"))
    dart_colors, dart_aliases = parse_dart_colors(dart_path)

    # Assert byte-identical parity with client_flutter/lib/core/theme/nuka_tokens.dart if present
    flutter_dart_path = repo_root / "client_flutter" / "lib" / "core" / "theme" / "nuka_tokens.dart"
    if flutter_dart_path.is_file():
        src_bytes = dart_path.read_bytes()
        dst_bytes = flutter_dart_path.read_bytes()
        if src_bytes != dst_bytes:
            errors.append(
                "ERROR: assets/branding_v3/nuka_tokens.dart and "
                "client_flutter/lib/core/theme/nuka_tokens.dart are NOT byte-identical."
            )
        else:
            notes.append(
                "OK: byte-identical parity between assets/branding_v3/nuka_tokens.dart "
                "and client_flutter/lib/core/theme/nuka_tokens.dart."
            )

    expected_pairs: dict[str, str] = {}
    for k, v in tokens.get("semanticAccents", {}).items():
        if isinstance(v, str):
            norm = normalize_json_color(v)
            if norm:
                expected_pairs[f"{k}Accent"] = norm

    for theme_name in ("light", "dark"):
        theme = tokens.get("themes", {}).get(theme_name, {})
        for k, v in theme.items():
            if k == "mascotFx" and isinstance(v, dict):
                suffix = cap_first(theme_name)
                for fx_k, fx_v in v.items():
                    dart_key = MASCOT_FX_KEY_MAP.get(fx_k)
                    norm = normalize_json_color(fx_v) if isinstance(fx_v, str) else None
                    if dart_key and norm:
                        expected_pairs[f"{dart_key}{suffix}"] = norm
                    else:
                        errors.append(f"ERROR: unmapped mascotFx key {theme_name}.{fx_k}")
            elif isinstance(v, str):
                norm = normalize_json_color(v)
                if norm:
                    expected_pairs[f"{theme_name}{cap_first(k)}"] = norm

    # JSON -> Dart parity
    for dart_key, json_val in sorted(expected_pairs.items()):
        dart_val = dart_colors.get(dart_key)
        if dart_val is None:
            errors.append(f"ERROR: missing Dart color constant NukaTokens.{dart_key} ({json_val})")
        elif dart_val != json_val:
            errors.append(
                f"ERROR: color parity mismatch for {dart_key}: "
                f"tokens.json={json_val} vs nuka_tokens.dart={dart_val}"
            )

    # Dart -> JSON reverse parity (allowing only the 3 intentional semantic aliases)
    for dart_key in sorted(dart_colors.keys()):
        if dart_key not in expected_pairs:
            errors.append(
                f"ERROR: extra Dart color constant NukaTokens.{dart_key} ({dart_colors[dart_key]}) not in tokens.json"
            )
    for alias_name, target_name in sorted(dart_aliases.items()):
        expected_target = EXPECTED_DART_ALIASES.get(alias_name)
        if expected_target is None:
            errors.append(
                f"ERROR: unexpected Dart color alias NukaTokens.{alias_name} = {target_name}"
            )
        elif target_name != expected_target:
            errors.append(
                f"ERROR: Dart color alias mismatch for {alias_name}: got {target_name}, expected {expected_target}"
            )
        elif target_name not in dart_colors:
            errors.append(
                f"ERROR: Dart color alias {alias_name} targets undefined constant {target_name}"
            )
    for alias_name, expected_target in sorted(EXPECTED_DART_ALIASES.items()):
        if alias_name not in dart_aliases:
            errors.append(
                f"ERROR: missing expected Dart color alias NukaTokens.{alias_name} = {expected_target}"
            )

    notes.append(
        f"OK: verified bidirectional parity for {len(expected_pairs)} token(s) "
        f"(hex + rgba) and {len(dart_aliases)} alias(es)."
    )

    # Verify WCAG 2.2 AA contrast across ALL surfaces incl. surface2, semantic pairs, userBubble, and controlBorder
    text_checks_count = 0
    for theme_name in ("light", "dark"):
        t = tokens["themes"][theme_name]
        surfaces = ("bg", "cardSolid", "surface", "surface2")
        for surf in surfaces:
            surf_hex = t[surf]
            for fg_key in ("fg", "fgSecondary", "muted", "primary", "warmAccent"):
                ratio = contrast_ratio(t[fg_key], surf_hex)
                text_checks_count += 1
                if ratio < 4.5:
                    errors.append(
                        f"ERROR: WCAG AA text fail {theme_name} {fg_key} ({t[fg_key]}) / "
                        f"{surf} ({surf_hex}): {ratio:.2f}:1 < 4.50:1"
                    )

        # Button primary foreground on primary
        r_btn = contrast_ratio(t["primaryFg"], t["primary"])
        text_checks_count += 1
        if r_btn < 4.5:
            errors.append(
                f"ERROR: WCAG AA text fail {theme_name} primaryFg/primary: {r_btn:.2f}:1 < 4.50:1"
            )

        # User bubble pair
        r_bub = contrast_ratio(t["userBubbleFg"], t["userBubbleBg"])
        text_checks_count += 1
        if r_bub < 4.5:
            errors.append(
                f"ERROR: WCAG AA text fail {theme_name} userBubbleFg/userBubbleBg: {r_bub:.2f}:1 < 4.50:1"
            )

        # Semantic warn/danger/ok fg on composited semantic bg (over base bg)
        for sem in ("warn", "danger", "ok"):
            sem_fg = t[f"{sem}Fg"]
            sem_bg = composite_over(t[f"{sem}Bg"], t["bg"])
            r_sem = contrast_ratio(sem_fg, sem_bg)
            text_checks_count += 1
            if r_sem < 4.5:
                errors.append(
                    f"ERROR: WCAG AA text fail {theme_name} {sem}Fg ({sem_fg}) / "
                    f"{sem}Bg ({sem_bg}): {r_sem:.2f}:1 < 4.50:1"
                )

        # Non-text UI control border (>= 3.0:1 across all surfaces incl. surface2)
        if "controlBorder" in t:
            cb_hex = t["controlBorder"]
            for surf in surfaces:
                r_cb = contrast_ratio(cb_hex, t[surf])
                text_checks_count += 1
                if r_cb < 3.0:
                    errors.append(
                        f"ERROR: WCAG non-text fail {theme_name} controlBorder ({cb_hex}) / "
                        f"{surf} ({t[surf]}): {r_cb:.2f}:1 < 3.00:1"
                    )

    light = tokens["themes"]["light"]
    dark = tokens["themes"]["dark"]
    for fx_k, fx_hex in light["mascotFx"].items():
        for bg in ("#F3EEE7", "#F5F0E9", "#E5DDD2"):
            ratio = contrast_ratio(fx_hex, bg)
            if ratio < 3.0:
                errors.append(f"ERROR: WCAG FX fail light.{fx_k} on {bg}: {ratio:.2f}:1 < 3.0:1")

    for fx_k, fx_hex in dark["mascotFx"].items():
        for bg in ("#0F1415", "#1E2729", "#111618"):
            ratio = contrast_ratio(fx_hex, bg)
            if ratio < 3.0:
                errors.append(f"ERROR: WCAG FX fail dark.{fx_k} on {bg}: {ratio:.2f}:1 < 3.0:1")

    notes.append(
        f"OK: evaluated {text_checks_count} WCAG 2.2 text/border contrast checks (incl. surface2) and mascot FX (>=3.0:1)."
    )
    return errors, notes


def check_mascot_state_machine(repo_root: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    sm_path = repo_root / "assets" / "branding_v3" / "nuka_mascot_state_machine.json"
    if not sm_path.is_file():
        errors.append("ERROR: missing assets/branding_v3/nuka_mascot_state_machine.json")
        return errors, notes

    sm = json.loads(sm_path.read_text(encoding="utf-8"))
    blocking = set(sm.get("pettingPolicy", {}).get("blockingStates", []))
    if blocking != EXPECTED_BLOCKING_STATES:
        errors.append(
            f"ERROR: pettingPolicy.blockingStates mismatch: got {sorted(blocking)}, "
            f"expected {sorted(EXPECTED_BLOCKING_STATES)}"
        )

    state_input = next((i for i in sm.get("inputs", []) if i.get("name") == "state"), None)
    if state_input is None or state_input.get("values") != EXPECTED_SERVER_STATES:
        errors.append("ERROR: mascot state input values do not match expected 0..8 mapping.")

    for overlay in ("petting", "shiny"):
        if overlay not in sm.get("states", {}):
            errors.append(f"ERROR: missing overlay state {overlay!r} in state machine.")

    shiny_ms = sm.get("autoReturnMs", {}).get("shiny")
    if shiny_ms != 4500:
        errors.append(f"ERROR: autoReturnMs.shiny expected 4500, got {shiny_ms!r}")

    if not sm.get("accessibilityAndPowerPolicy", {}).get("respectsReducedMotion"):
        errors.append("ERROR: accessibilityAndPowerPolicy.respectsReducedMotion must be true.")

    notes.append("OK: validated nuka_mascot_state_machine.json schema and blockingStates.")
    return errors, notes


def check_svg_icons(repo_root: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    icons_dir = repo_root / "assets" / "branding_v3" / "ui_icons"
    if not icons_dir.is_dir():
        errors.append("ERROR: missing assets/branding_v3/ui_icons/")
        return errors, notes

    svgs = sorted(p for p in icons_dir.iterdir() if p.is_file() and p.suffix.lower() == ".svg")
    if len(svgs) != 25:
        errors.append(f"ERROR: expected 25 SVG icons in ui_icons/, found {len(svgs)}.")
    else:
        notes.append("OK: found all 25 SVG icons in assets/branding_v3/ui_icons/.")
    return errors, notes


def check_design_csp_and_unicode(repo_root: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    notes: list[str] = []
    design_dir = repo_root / "design"
    if not design_dir.is_dir():
        errors.append("ERROR: missing design/ directory.")
        return errors, notes

    html_files = sorted(design_dir.glob("*.html"))
    branding_dir = repo_root / "assets" / "branding_v3"
    if branding_dir.is_dir():
        html_files.extend(sorted(branding_dir.glob("*.html")))
    for html_path in html_files:
        text = html_path.read_text(encoding="utf-8", errors="replace")
        m = CSP_RE.search(text)
        if not m:
            errors.append(f"ERROR: missing CSP meta tag in {html_path.relative_to(repo_root)}")
        else:
            csp = m.group("val")
            script_src_ok = "script-src 'self'" in csp
            if script_src_ok:
                directive = csp.split("script-src", 1)[1].split(";", 1)[0]
                if "unsafe-inline" in directive or "unsafe-eval" in directive:
                    script_src_ok = False
            if not script_src_ok:
                errors.append(
                    f"ERROR: {html_path.relative_to(repo_root)} does not enforce strict script-src 'self': {csp}"
                )
    notes.append(f"OK: checked CSP script-src 'self' on {len(html_files)} HTML file(s) in design/ & assets/branding_v3/.")

    scan_dirs = [
        design_dir,
        repo_root / "assets" / "branding_v3",
        repo_root / "client_flutter" / "lib" / "l10n",
    ]
    text_exts = {".md", ".html", ".css", ".js", ".json", ".dart", ".svg", ".arb"}
    unicode_hits = 0
    for sdir in scan_dirs:
        if not sdir.is_dir():
            continue
        for fpath in sorted(sdir.rglob("*")):
            if fpath.is_file() and fpath.suffix.lower() in text_exts:
                content = fpath.read_text(encoding="utf-8", errors="replace")
                for ch, label in FORBIDDEN_CHARS.items():
                    if ch in content:
                        unicode_hits += 1
                        errors.append(
                            f"ERROR: forbidden {label} found in {fpath.relative_to(repo_root)}"
                        )
                for m_em in EMOJI_RE.finditer(content):
                    ch = m_em.group(0)
                    if ch not in FORBIDDEN_CHARS:
                        unicode_hits += 1
                        errors.append(
                            f"ERROR: forbidden emoji U+{ord(ch):04X} found in {fpath.relative_to(repo_root)}"
                        )
                        break
    if unicode_hits == 0:
        notes.append("OK: zero forbidden Unicode (U+2014, U+2013, U+2713, emojis) in design/, assets/branding_v3/, and l10n/*.arb.")
    return errors, notes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", "--root", dest="repo_root", type=Path, default=Path("."))
    args = parser.parse_args()
    repo_root = args.repo_root.resolve()

    all_errors: list[str] = []
    all_notes: list[str] = []
    for fn in (
        check_tokens_parity_and_wcag,
        check_mascot_state_machine,
        check_svg_icons,
        check_design_csp_and_unicode,
    ):
        e, n = fn(repo_root)
        all_errors.extend(e)
        all_notes.extend(n)

    for note in all_notes:
        print(note)
    for err in all_errors:
        print(err, file=sys.stderr)

    if all_errors:
        print(f"FAIL: {len(all_errors)} violation(s) detected.", file=sys.stderr)
        return 1
    print("PASS: design tokens parity, WCAG 2.2 contrast, mascot SM, SVG icons, and CSP checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

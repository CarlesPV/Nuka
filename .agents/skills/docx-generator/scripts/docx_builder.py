"""
Motor estandarizado de generacion de documentos Word (.docx) para la skill docx-generator.

Implementa el sistema de diseno corporativo-tecnologico:
- Pagina A4 con margenes de 2.5 cm y tipografia universal Calibri (+ Consolas para codigo).
- Texto cuerpo, listas y callouts justificados; tablas con texto a la izquierda y numeros a la derecha.
- Portada minimalista ejecutiva, ficha tecnica / control de versiones e indice automatico de Word.
- Encabezados sutiles y pie 'Pagina X' ocultos en la portada.
- Higiene estricta de paginacion (keep_with_next, widow_control, cantSplit, tblHeader).
- Prohibicion automatica de raya larga ('—') y semirraya ('–'), sustituidas por '-'.
"""

from __future__ import annotations

import os
import re
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Pt, RGBColor


# ---------------------------------------------------------------------------
# Paleta oficial (Corporativo Moderno + Tecnologico Limpio)
# ---------------------------------------------------------------------------

COLORS = {
    "primary_dark": "1B365D",      # Azul Marino Pizarra (Titulo portada, H1, cabeceras tabla)
    "primary_mid": "2B5B84",       # Azul Acero Indigo (H2, acentos secundarios)
    "accent_teal": "0E7490",       # Teal Pizarra (linea portada, categoria, H3)
    "accent_cyan": "0891B2",       # Cian suave (destacados puntuales)
    "text_body": "1F2937",         # Gris Carbon (cuerpo principal)
    "text_secondary": "4B5563",    # Gris Pizarra (subtitulos, descripciones pie)
    "text_muted": "64748B",        # Gris Neutro (encabezado, pie, etiquetas)
    "zebra_fill": "F4F7FA",        # Hielo Pizarra (filas pares tabla)
    "border_subtle": "CBD5E1",     # Gris Borde (divisores finos)
    "border_light": "E2E8F0",      # Gris muy claro (bordes secundarios)
    "table_border": "334155",      # Gris pizarra oscuro solido (rejilla completa de tablas)
    "table_border_outer": "1B365D", # Marco exterior de tablas
    "code_bg": "F8FAFC",           # Fondo bloques de codigo
    "code_text": "1E293B",         # Texto codigo
    "white": "FFFFFF",
}

CALLOUT_STYLES = {
    "nota": {
        "label": "NOTA",
        "border": "2B5B84",
        "fill": "F0F6FC",
        "title_color": "1B365D",
    },
    "clave": {
        "label": "RESUMEN CLAVE",
        "border": "0E7490",
        "fill": "F0FDFA",
        "title_color": "0E7490",
    },
    "importante": {
        "label": "IMPORTANTE",
        "border": "B45309",
        "fill": "FFFBEB",
        "title_color": "92400E",
    },
    "advertencia": {
        "label": "ADVERTENCIA",
        "border": "B91C1C",
        "fill": "FEF2F2",
        "title_color": "991B1B",
    },
}

FONT_MAIN = "Calibri"
FONT_CODE = "Consolas"
CONTENT_WIDTH_CM = 16.0  # A4 (21.0 cm) - 2 * 2.5 cm


_HEX_COLOR_RE = re.compile(r"^[0-9A-Fa-f]{6}$")


def _validate_hex_color(hex_color: str) -> str:
    """Valida que un color sea exactamente 6 digitos hexadecimales (sin '#')."""
    if not isinstance(hex_color, str):
        raise ValueError(f"Color hexadecimal invalido: {hex_color!r}")
    clean = hex_color.strip().lstrip("#")
    if not _HEX_COLOR_RE.fullmatch(clean):
        raise ValueError(
            f"Color hexadecimal invalido: {hex_color!r}. Se esperan 6 digitos hexadecimales."
        )
    return clean.upper()


def hex_to_rgb(hex_color: str) -> RGBColor:
    clean = _validate_hex_color(hex_color)
    return RGBColor(int(clean[0:2], 16), int(clean[2:4], 16), int(clean[4:6], 16))


def sanitize_text(text: str) -> str:
    """Reemplaza rayas largas y semirrayas por guion normal '-'."""
    if not text:
        return text
    # Sustituir raya larga (—) y semirraya (–) por guion normal (-)
    text = text.replace("\u2014", "-").replace("\u2013", "-")
    return text


def _is_numeric_cell(value: str) -> bool:
    """Detecta valores numericos, porcentajes, divisas o magnitudes simples."""
    s = value.strip()
    if not s or s == "-":
        return False
    units = r"tok/s|KiB|MiB|GiB|TiB|KB|MB|GB|TB|EUR|USD|GBP|min|ms|pp|B|h|d|a|s|x|k|M|%|€|\$|£"
    pattern = rf"^[+\-~<>]?\s*[$€£]?\s*\d[\d.,\s]*\s*(?:{units})?$"
    return bool(re.match(pattern, s))


# ---------------------------------------------------------------------------
# Utilidades XML de bajo nivel para OOXML limpio
# ---------------------------------------------------------------------------

def _set_run_font(run, font_name: str = FONT_MAIN, size_pt: Optional[float] = None,
                  bold: Optional[bool] = None, italic: Optional[bool] = None,
                  color_hex: Optional[str] = None, lang: str = "es-ES") -> None:
    run.font.name = font_name
    rPr = run._r.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    for attr in ("ascii", "hAnsi", "cs", "eastAsia"):
        rFonts.set(qn(f"w:{attr}"), font_name)

    if size_pt is not None:
        run.font.size = Pt(size_pt)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic
    if color_hex is not None:
        run.font.color.rgb = hex_to_rgb(color_hex)

    lang_el = rPr.find(qn("w:lang"))
    if lang_el is None:
        lang_el = OxmlElement("w:lang")
        rPr.append(lang_el)
    lang_el.set(qn("w:val"), lang)


def _set_paragraph_bottom_border(paragraph, color_hex: str, size_eighths: int = 8, space: int = 4) -> None:
    valid_color = _validate_hex_color(color_hex)
    pPr = paragraph._p.get_or_add_pPr()
    pBdr = pPr.find(qn("w:pBdr"))
    if pBdr is None:
        pBdr = OxmlElement("w:pBdr")
        pPr.append(pBdr)
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), str(size_eighths))
    bottom.set(qn("w:space"), str(space))
    bottom.set(qn("w:color"), valid_color)
    pBdr.append(bottom)


def _set_paragraph_top_border(paragraph, color_hex: str, size_eighths: int = 4, space: int = 4) -> None:
    valid_color = _validate_hex_color(color_hex)
    pPr = paragraph._p.get_or_add_pPr()
    pBdr = pPr.find(qn("w:pBdr"))
    if pBdr is None:
        pBdr = OxmlElement("w:pBdr")
        pPr.append(pBdr)
    top = OxmlElement("w:top")
    top.set(qn("w:val"), "single")
    top.set(qn("w:sz"), str(size_eighths))
    top.set(qn("w:space"), str(space))
    top.set(qn("w:color"), valid_color)
    pBdr.append(top)


def _set_cell_shading(cell, fill_hex: str) -> None:
    valid_fill = _validate_hex_color(fill_hex)
    tcPr = cell._tc.get_or_add_tcPr()
    for existing in tcPr.findall(qn("w:shd")):
        tcPr.remove(existing)
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:fill"), valid_fill)
    tcPr.append(shd)


def _set_cell_margins(cell, top_dxa: int = 100, bottom_dxa: int = 100,
                      left_dxa: int = 140, right_dxa: int = 140) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    for existing in tcPr.findall(qn("w:tcMar")):
        tcPr.remove(existing)
    tcMar = OxmlElement("w:tcMar")
    for side, val in (("top", top_dxa), ("bottom", bottom_dxa), ("left", left_dxa), ("right", right_dxa)):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:w"), str(val))
        el.set(qn("w:type"), "dxa")
        tcMar.append(el)
    tcPr.append(tcMar)


def _set_cell_borders(cell, top=None, bottom=None, left=None, right=None) -> None:
    """Cada borde es tupla (val, sz_eighths, color_hex) o ('none', 0, 'FFFFFF')."""
    tcPr = cell._tc.get_or_add_tcPr()
    for existing in tcPr.findall(qn("w:tcBorders")):
        tcPr.remove(existing)
    tcBorders = OxmlElement("w:tcBorders")
    for side, spec in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        if spec is None:
            continue
        val, sz, color = spec
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), val)
        if val != "none":
            el.set(qn("w:sz"), str(sz))
            el.set(qn("w:space"), "0")
            el.set(qn("w:color"), _validate_hex_color(color))
        tcBorders.append(el)
    tcPr.append(tcBorders)


def _set_table_borders_none(table) -> None:
    tblPr = table._tbl.tblPr
    for existing in tblPr.findall(qn("w:tblBorders")):
        tblPr.remove(existing)
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        '<w:top w:val="none" w:sz="0" w:space="0" w:color="auto"/>'
        '<w:left w:val="none" w:sz="0" w:space="0" w:color="auto"/>'
        '<w:bottom w:val="none" w:sz="0" w:space="0" w:color="auto"/>'
        '<w:right w:val="none" w:sz="0" w:space="0" w:color="auto"/>'
        '<w:insideH w:val="none" w:sz="0" w:space="0" w:color="auto"/>'
        '<w:insideV w:val="none" w:sz="0" w:space="0" w:color="auto"/>'
        '</w:tblBorders>'
    )
    tblPr.append(borders)


def _set_table_fixed_layout(table, col_widths_cm: Sequence[float]) -> None:
    total_dxa = int(round(sum(col_widths_cm) * 567))
    tblPr = table._tbl.tblPr

    for existing in tblPr.findall(qn("w:tblW")):
        tblPr.remove(existing)
    tblW = OxmlElement("w:tblW")
    tblW.set(qn("w:w"), str(total_dxa))
    tblW.set(qn("w:type"), "dxa")
    tblPr.append(tblW)

    for existing in tblPr.findall(qn("w:tblLayout")):
        tblPr.remove(existing)
    tblLayout = OxmlElement("w:tblLayout")
    tblLayout.set(qn("w:type"), "fixed")
    tblPr.append(tblLayout)

    # Ajustar tblGrid
    tblGrid = table._tbl.tblGrid
    if tblGrid is not None:
        for child in list(tblGrid):
            tblGrid.remove(child)
        for w_cm in col_widths_cm:
            gc = OxmlElement("w:gridCol")
            gc.set(qn("w:w"), str(int(round(w_cm * 567))))
            tblGrid.append(gc)

    for row in table.rows:
        for idx, w_cm in enumerate(col_widths_cm):
            cell = row.cells[idx]
            cell.width = Cm(w_cm)
            tcPr = cell._tc.get_or_add_tcPr()
            for existing in tcPr.findall(qn("w:tcW")):
                tcPr.remove(existing)
            tcW = OxmlElement("w:tcW")
            tcW.set(qn("w:w"), str(int(round(w_cm * 567))))
            tcW.set(qn("w:type"), "dxa")
            tcPr.append(tcW)


def _set_row_cant_split(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    if trPr.find(qn("w:cantSplit")) is None:
        trPr.append(OxmlElement("w:cantSplit"))


def _set_row_header(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    if trPr.find(qn("w:tblHeader")) is None:
        trPr.append(OxmlElement("w:tblHeader"))


def _add_field_run(paragraph, field_instr: str, size_pt: float = 8.5,
                   color_hex: str = COLORS["text_secondary"], bold: bool = False) -> None:
    """Inserta un campo dinamico nativo de Word (PAGE, NUMPAGES, etc.)."""
    r_begin = paragraph.add_run()
    _set_run_font(r_begin, FONT_MAIN, size_pt, bold=bold, color_hex=color_hex)
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    r_begin._r.append(fld_begin)

    r_instr = paragraph.add_run()
    _set_run_font(r_instr, FONT_MAIN, size_pt, bold=bold, color_hex=color_hex)
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" {field_instr} "
    r_instr._r.append(instr)

    r_sep = paragraph.add_run()
    _set_run_font(r_sep, FONT_MAIN, size_pt, bold=bold, color_hex=color_hex)
    fld_sep = OxmlElement("w:fldChar")
    fld_sep.set(qn("w:fldCharType"), "separate")
    r_sep._r.append(fld_sep)

    r_val = paragraph.add_run("1")
    _set_run_font(r_val, FONT_MAIN, size_pt, bold=bold, color_hex=color_hex)

    r_end = paragraph.add_run()
    _set_run_font(r_end, FONT_MAIN, size_pt, bold=bold, color_hex=color_hex)
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    r_end._r.append(fld_end)


def _find_closing_delim(text: str, start: int, delim: str) -> int:
    """Busca el delimitador de cierre saltando segmentos `codigo` y evitando espacio previo."""
    n = len(text)
    dlen = len(delim)
    i = start
    while i <= n - dlen:
        if text[i] == "`":
            code_end = text.find("`", i + 1)
            if code_end != -1:
                i = code_end + 1
                continue
        if text[i] == "*":
            run_len = 0
            while i + run_len < n and text[i + run_len] == "*":
                run_len += 1
            can_close = i > start and not text[i - 1].isspace()
            if dlen == 1:
                if can_close and (run_len == 1 or run_len >= 3):
                    return i + run_len - 1
                i += run_len
                continue
            if dlen == 2:
                if can_close and run_len >= 2:
                    return i + (1 if run_len == 3 else 0)
                i += run_len
                continue
            if dlen == 3:
                if can_close and run_len >= 3:
                    return i + run_len - 3
                i += run_len
                continue
        i += 1
    return -1


def _iter_inline_spans(text: str, bold: bool = False, italic: bool = False):
    """Parser inline recursivo: **negrita**, *cursiva*, ***ambas*** y `codigo`."""
    n = len(text)
    i = 0
    buf: List[str] = []

    def flush():
        if buf:
            yield ("".join(buf), bold, italic, False)
            buf.clear()

    while i < n:
        ch = text[i]
        if ch == "`":
            j = text.find("`", i + 1)
            if j != -1 and j > i + 1:
                yield from flush()
                yield (text[i + 1:j], False, False, True)
                i = j + 1
                continue
        elif text.startswith("***", i) and i + 3 < n and not text[i + 3].isspace():
            j = _find_closing_delim(text, i + 3, "***")
            if j != -1:
                yield from flush()
                yield from _iter_inline_spans(text[i + 3:j], bold=True, italic=True)
                i = j + 3
                continue
        if text.startswith("**", i) and i + 2 < n and not text[i + 2].isspace():
            j = _find_closing_delim(text, i + 2, "**")
            if j != -1:
                yield from flush()
                yield from _iter_inline_spans(text[i + 2:j], bold=True, italic=italic)
                i = j + 2
                continue
        elif ch == "*" and i + 1 < n and not text[i + 1].isspace():
            j = _find_closing_delim(text, i + 1, "*")
            if j != -1:
                yield from flush()
                yield from _iter_inline_spans(text[i + 1:j], bold=bold, italic=True)
                i = j + 1
                continue
        buf.append(ch)
        i += 1

    yield from flush()


def _append_rich_runs(paragraph, text: str, size_pt: float = 10.5,
                      color_hex: str = COLORS["text_body"], bold: bool = False,
                      italic: bool = False) -> None:
    """Soporta formato inline anidado: **negrita**, *cursiva*, ***ambas*** y `codigo`."""
    clean = sanitize_text(text)
    for span_text, is_bold, is_italic, is_code in _iter_inline_spans(clean, bold=bold, italic=italic):
        if not span_text:
            continue
        run = paragraph.add_run(span_text)
        if is_code:
            _set_run_font(run, FONT_CODE, max(size_pt - 1.0, 8.5), bold=False, italic=False,
                          color_hex=COLORS["primary_dark"])
        else:
            _set_run_font(run, FONT_MAIN, size_pt, bold=is_bold, italic=is_italic, color_hex=color_hex)


# ---------------------------------------------------------------------------
# Clase principal DocxBuilder
# ---------------------------------------------------------------------------

class DocxBuilder:
    """Constructor profesional de documentos Word para la skill docx-generator."""

    def __init__(self, lang: str = "es-ES") -> None:
        self.doc = Document()
        self.lang = lang
        self._h_counters = [0, 0, 0]
        self._table_count = 0
        self._figure_count = 0
        self.headings: List[Tuple[str, int]] = []  # (texto completo, nivel)
        self._toc_anchor_p = None
        self._toc_finalized = False

        self._configure_page_and_styles()
        self._enable_update_fields_on_open()

    def _configure_page_and_styles(self) -> None:
        section = self.doc.sections[0]
        section.page_width = Cm(21.0)
        section.page_height = Cm(29.7)
        section.top_margin = Cm(2.5)
        section.bottom_margin = Cm(2.5)
        section.left_margin = Cm(2.5)
        section.right_margin = Cm(2.5)
        section.header_distance = Cm(1.25)
        section.footer_distance = Cm(1.25)
        section.different_first_page_header_footer = True

        # Estilo Normal
        normal = self.doc.styles["Normal"]
        normal.font.name = FONT_MAIN
        normal.font.size = Pt(10.5)
        normal.font.color.rgb = hex_to_rgb(COLORS["text_body"])
        rPr = normal.element.get_or_add_rPr()
        rFonts = rPr.find(qn("w:rFonts"))
        if rFonts is None:
            rFonts = OxmlElement("w:rFonts")
            rPr.insert(0, rFonts)
        for attr in ("ascii", "hAnsi", "cs", "eastAsia"):
            rFonts.set(qn(f"w:{attr}"), FONT_MAIN)
        lang_el = rPr.find(qn("w:lang"))
        if lang_el is None:
            lang_el = OxmlElement("w:lang")
            rPr.append(lang_el)
        lang_el.set(qn("w:val"), self.lang)

        pf = normal.paragraph_format
        pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        pf.line_spacing = 1.15
        pf.space_before = Pt(0)
        pf.space_after = Pt(6)
        pf.widow_control = True

        # Estilos Heading 1, 2, 3
        heading_specs = [
            ("Heading 1", 16.0, COLORS["primary_dark"], 0, 8),
            ("Heading 2", 13.0, COLORS["primary_mid"], 12, 5),
            ("Heading 3", 11.0, COLORS["accent_teal"], 9, 4),
        ]
        for style_name, size_pt, color_hex, before_pt, after_pt in heading_specs:
            st = self.doc.styles[style_name]
            st.font.name = FONT_MAIN
            st.font.size = Pt(size_pt)
            st.font.bold = True
            st.font.color.rgb = hex_to_rgb(color_hex)
            srPr = st.element.get_or_add_rPr()
            srFonts = srPr.find(qn("w:rFonts"))
            if srFonts is None:
                srFonts = OxmlElement("w:rFonts")
                srPr.insert(0, srFonts)
            for attr in ("ascii", "hAnsi", "cs", "eastAsia"):
                srFonts.set(qn(f"w:{attr}"), FONT_MAIN)

            spf = st.paragraph_format
            spf.alignment = WD_ALIGN_PARAGRAPH.LEFT
            spf.space_before = Pt(before_pt)
            spf.space_after = Pt(after_pt)
            spf.line_spacing = 1.15
            spf.keep_with_next = True
            spf.widow_control = True

    def _enable_update_fields_on_open(self) -> None:
        settings = self.doc.settings.element
        if settings.find(qn("w:updateFields")) is None:
            upd = OxmlElement("w:updateFields")
            upd.set(qn("w:val"), "true")
            settings.append(upd)

    # ------------------------------------------------------------------
    # Encabezado y pie de pagina (ocultos en portada)
    # ------------------------------------------------------------------

    def setup_header_footer(self, doc_title: str, footer_left: str = "",
                            version_tag: str = "") -> None:
        # footer_left se mantiene en la firma por compatibilidad, pero se ignora
        # para respetar la regla de pie limpio con unicamente 'Pagina X'.
        del footer_left
        section = self.doc.sections[0]
        doc_title = sanitize_text(doc_title)
        version_tag = sanitize_text(version_tag)

        # Encabezado (paginas 2+): parrafo en linea sin tabla
        header = section.header
        hp = header.paragraphs[0]
        hp.style = self.doc.styles["Normal"]
        hp.alignment = WD_ALIGN_PARAGRAPH.LEFT
        hp.paragraph_format.space_before = Pt(0)
        hp.paragraph_format.space_after = Pt(4)
        hp.paragraph_format.line_spacing = 1.0
        hp.paragraph_format.tab_stops.clear_all()
        hp.paragraph_format.tab_stops.add_tab_stop(Cm(CONTENT_WIDTH_CM), WD_TAB_ALIGNMENT.RIGHT)

        r_hl = hp.add_run(doc_title)
        _set_run_font(r_hl, FONT_MAIN, 8.5, bold=False, color_hex=COLORS["text_muted"], lang=self.lang)
        if version_tag:
            r_hr = hp.add_run(f"\t{version_tag}")
            _set_run_font(r_hr, FONT_MAIN, 8.5, bold=False, color_hex=COLORS["text_muted"], lang=self.lang)
        _set_paragraph_bottom_border(hp, COLORS["border_subtle"], size_eighths=4, space=4)

        # Pie de pagina (paginas 2+): parrafo en linea sin tabla con unicamente 'Pagina X'
        footer = section.footer
        fp = footer.paragraphs[0]
        fp.style = self.doc.styles["Normal"]
        fp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        fp.paragraph_format.space_before = Pt(4)
        fp.paragraph_format.space_after = Pt(0)
        fp.paragraph_format.line_spacing = 1.0
        fp.paragraph_format.tab_stops.clear_all()
        _set_paragraph_top_border(fp, COLORS["border_subtle"], size_eighths=4, space=4)

        r_pg = fp.add_run("Página ")
        _set_run_font(r_pg, FONT_MAIN, 8.5, bold=False, color_hex=COLORS["text_secondary"], lang=self.lang)
        _add_field_run(fp, "PAGE", size_pt=8.5, color_hex=COLORS["text_secondary"], bold=True)

    # ------------------------------------------------------------------
    # Portada minimalista ejecutiva
    # ------------------------------------------------------------------

    def add_cover_page(self, title: str, subtitle: str, category: str,
                       metadata: Sequence[Tuple[str, str]],
                       logo_path: Optional[str] = None) -> None:
        title = sanitize_text(title)
        subtitle = sanitize_text(subtitle)
        category = sanitize_text(category).upper()

        # Logotipo opcional o espacio superior limpio
        if logo_path and os.path.isfile(logo_path):
            p_logo = self.doc.add_paragraph()
            p_logo.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p_logo.paragraph_format.space_before = Pt(6)
            p_logo.paragraph_format.space_after = Pt(48)
            p_logo.add_run().add_picture(logo_path, width=Cm(4.0))
        else:
            p_sp = self.doc.add_paragraph()
            p_sp.paragraph_format.space_before = Pt(68)
            p_sp.paragraph_format.space_after = Pt(0)

        # Etiqueta de categoria
        p_cat = self.doc.add_paragraph()
        p_cat.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p_cat.paragraph_format.space_before = Pt(0)
        p_cat.paragraph_format.space_after = Pt(8)
        r_cat = p_cat.add_run(category)
        _set_run_font(r_cat, FONT_MAIN, 9.5, bold=True, color_hex=COLORS["accent_teal"], lang=self.lang)

        # Linea fina de acento (barra horizontal limpia)
        p_line = self.doc.add_paragraph()
        p_line.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p_line.paragraph_format.space_before = Pt(0)
        p_line.paragraph_format.space_after = Pt(18)
        p_line.paragraph_format.line_spacing = Pt(4)
        _set_paragraph_bottom_border(p_line, COLORS["accent_teal"], size_eighths=16, space=1)

        # Titulo principal
        p_title = self.doc.add_paragraph()
        p_title.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p_title.paragraph_format.space_before = Pt(0)
        p_title.paragraph_format.space_after = Pt(12)
        p_title.paragraph_format.line_spacing = 1.12
        r_title = p_title.add_run(title)
        _set_run_font(r_title, FONT_MAIN, 26.0, bold=True, color_hex=COLORS["primary_dark"], lang=self.lang)

        # Subtitulo
        p_sub = self.doc.add_paragraph()
        p_sub.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p_sub.paragraph_format.space_before = Pt(0)
        p_sub.paragraph_format.space_after = Pt(24)
        p_sub.paragraph_format.line_spacing = 1.25
        r_sub = p_sub.add_run(subtitle)
        _set_run_font(r_sub, FONT_MAIN, 13.0, bold=False, color_hex=COLORS["text_secondary"], lang=self.lang)

        # Espacio ejecutivo equilibrado para ubicar los metadatos en el tercio inferior
        spacer_lines = max(6, 12 - len(metadata))
        for _ in range(spacer_lines):
            ps = self.doc.add_paragraph()
            ps.paragraph_format.space_before = Pt(0)
            ps.paragraph_format.space_after = Pt(10)

        # Tabla de metadatos en portada con rejilla completa solida (coherente con el resto de tablas)
        tbl = self.doc.add_table(rows=len(metadata), cols=2)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        _set_table_borders_none(tbl)
        _set_table_fixed_layout(tbl, [4.8, 11.2])

        for row_idx, (k, v) in enumerate(metadata):
            row = tbl.rows[row_idx]
            _set_row_cant_split(row)
            c0, c1 = row.cells[0], row.cells[1]
            fill = COLORS["zebra_fill"] if row_idx % 2 == 0 else COLORS["white"]
            border_t = ("single", 8, COLORS["table_border_outer"]) if row_idx == 0 else ("single", 4, COLORS["table_border"])
            border_b = ("single", 8, COLORS["table_border_outer"]) if row_idx == len(metadata) - 1 else ("single", 4, COLORS["table_border"])

            for col_idx, (cell, txt, is_bold, col_hex) in enumerate([
                (c0, k, True, COLORS["primary_dark"]),
                (c1, v, False, COLORS["text_body"]),
            ]):
                cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
                _set_cell_shading(cell, fill)
                _set_cell_margins(cell, top_dxa=75, bottom_dxa=75, left_dxa=120, right_dxa=120)
                border_l = ("single", 8, COLORS["table_border_outer"]) if col_idx == 0 else ("single", 4, COLORS["table_border"])
                border_r = ("single", 8, COLORS["table_border_outer"]) if col_idx == 1 else ("single", 4, COLORS["table_border"])
                _set_cell_borders(cell, top=border_t, bottom=border_b, left=border_l, right=border_r)

                p = cell.paragraphs[0]
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
                p.paragraph_format.space_before = Pt(0)
                p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.line_spacing = 1.1
                r = p.add_run(sanitize_text(txt))
                _set_run_font(r, FONT_MAIN, 9.5, bold=is_bold, color_hex=col_hex, lang=self.lang)

        self.doc.add_page_break()

    # ------------------------------------------------------------------
    # Ficha tecnica y control de versiones (Pagina 2)
    # ------------------------------------------------------------------

    def add_document_control(self, tech_sheet: Sequence[Tuple[str, str]],
                             version_history: Sequence[Sequence[str]],
                             dedicated_page: bool = True) -> None:
        self._add_front_matter_title("Ficha técnica y control de versiones")

        # Subbloque 1: Ficha tecnica
        p_sub1 = self.doc.add_paragraph()
        p_sub1.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p_sub1.paragraph_format.space_before = Pt(4)
        p_sub1.paragraph_format.space_after = Pt(5)
        p_sub1.paragraph_format.keep_with_next = True
        r1 = p_sub1.add_run("Identificación del documento")
        _set_run_font(r1, FONT_MAIN, 11.5, bold=True, color_hex=COLORS["primary_mid"], lang=self.lang)

        tbl = self.doc.add_table(rows=len(tech_sheet), cols=2)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        _set_table_borders_none(tbl)
        _set_table_fixed_layout(tbl, [5.0, 11.0])

        for i, (label, val) in enumerate(tech_sheet):
            row = tbl.rows[i]
            _set_row_cant_split(row)
            fill = COLORS["zebra_fill"] if i % 2 == 0 else COLORS["white"]
            border_t = ("single", 8, COLORS["table_border_outer"]) if i == 0 else ("single", 4, COLORS["table_border"])
            border_b = ("single", 8, COLORS["table_border_outer"]) if i == len(tech_sheet) - 1 else ("single", 4, COLORS["table_border"])

            for idx, (txt, is_bold, col_hex) in enumerate([
                (label, True, COLORS["primary_dark"]),
                (val, False, COLORS["text_body"]),
            ]):
                c = row.cells[idx]
                c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
                _set_cell_shading(c, fill)
                _set_cell_margins(c, top_dxa=85, bottom_dxa=85, left_dxa=130, right_dxa=130)
                border_l = ("single", 8, COLORS["table_border_outer"]) if idx == 0 else ("single", 4, COLORS["table_border"])
                border_r = ("single", 8, COLORS["table_border_outer"]) if idx == 1 else ("single", 4, COLORS["table_border"])
                _set_cell_borders(c, top=border_t, bottom=border_b, left=border_l, right=border_r)
                p = c.paragraphs[0]
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
                p.paragraph_format.space_before = Pt(0)
                p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.line_spacing = 1.1
                r = p.add_run(sanitize_text(txt))
                _set_run_font(r, FONT_MAIN, 9.5, bold=is_bold, color_hex=col_hex, lang=self.lang)

        # Subbloque 2: Historial de versiones
        p_sub2 = self.doc.add_paragraph()
        p_sub2.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p_sub2.paragraph_format.space_before = Pt(16)
        p_sub2.paragraph_format.space_after = Pt(5)
        p_sub2.paragraph_format.keep_with_next = True
        r2 = p_sub2.add_run("Control de versiones")
        _set_run_font(r2, FONT_MAIN, 11.5, bold=True, color_hex=COLORS["primary_mid"], lang=self.lang)

        self.add_table(
            headers=["Versión", "Fecha", "Autor / Equipo", "Descripción de cambios"],
            rows=version_history,
            caption=None,
            col_widths=[2.0, 2.6, 3.8, 7.6],
            col_alignments=["left", "left", "left", "left"],
            increment_counter=False,
        )

        if dedicated_page:
            self.doc.add_page_break()

    def _add_front_matter_title(self, text: str) -> None:
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(10)
        p.paragraph_format.keep_with_next = True
        r = p.add_run(sanitize_text(text))
        _set_run_font(r, FONT_MAIN, 16.0, bold=True, color_hex=COLORS["primary_dark"], lang=self.lang)
        _set_paragraph_bottom_border(p, COLORS["accent_teal"], size_eighths=8, space=4)

    # ------------------------------------------------------------------
    # Indice automatico de Word (con entradas pre-pobladas + actualizable)
    # ------------------------------------------------------------------

    def add_toc(self, title: str = "Índice de contenidos") -> None:
        """Inserta la pagina del Indice de contenidos. Se completa automaticamente al guardar."""
        self._add_front_matter_title(title)
        # Parrafo ancla que se reemplazara al finalizar con el campo TOC y entradas reales
        self._toc_anchor_p = self.doc.add_paragraph()
        self._toc_anchor_p.paragraph_format.space_before = Pt(0)
        self._toc_anchor_p.paragraph_format.space_after = Pt(0)

    def _build_toc_paragraphs(self, page_map: Optional[Dict[str, int]] = None) -> None:
        """Construye un campo TOC nativo de Word con entradas cacheadas estilizadas y lideres de puntos."""
        if self._toc_anchor_p is None or self._toc_finalized:
            return

        anchor_el = self._toc_anchor_p._p
        parent = anchor_el.getparent()
        insert_idx = list(parent).index(anchor_el)

        entries = self.headings if self.headings else [("Sin encabezados registrados", 1)]
        created_elements = []

        for idx, (heading_text, level) in enumerate(entries):
            p_el = OxmlElement("w:p")
            pPr = OxmlElement("w:pPr")

            # Estilo limpio, sin justificacion, con tabulador derecho + lider de puntos
            tabs = OxmlElement("w:tabs")
            tab = OxmlElement("w:tab")
            tab.set(qn("w:val"), "right")
            tab.set(qn("w:leader"), "dot")
            tab.set(qn("w:pos"), str(int(round(CONTENT_WIDTH_CM * 567))))
            tabs.append(tab)
            pPr.append(tabs)

            spacing = OxmlElement("w:spacing")
            if level == 1:
                spacing.set(qn("w:before"), "90" if idx > 0 else "40")
                spacing.set(qn("w:after"), "40")
            elif level == 2:
                spacing.set(qn("w:before"), "20")
                spacing.set(qn("w:after"), "25")
            else:
                spacing.set(qn("w:before"), "10")
                spacing.set(qn("w:after"), "20")
            spacing.set(qn("w:line"), "260")
            spacing.set(qn("w:lineRule"), "auto")
            pPr.append(spacing)

            indent_cm = {1: 0.0, 2: 0.65, 3: 1.30}.get(level, 1.30)
            if indent_cm > 0:
                ind = OxmlElement("w:ind")
                ind.set(qn("w:left"), str(int(round(indent_cm * 567))))
                pPr.append(ind)

            p_el.append(pPr)

            # En el primer parrafo abrimos el campo nativo TOC de Word
            if idx == 0:
                p_el.append(self._make_fld_char_run("begin"))
                p_el.append(self._make_instr_run(' TOC \\o "1-3" \\h \\z \\u '))
                p_el.append(self._make_fld_char_run("separate"))

            # Texto de la entrada + tabulador + numero de pagina
            is_bold = level == 1
            size_half_pt = {1: 21, 2: 20, 3: 19}.get(level, 19)  # 10.5pt, 10pt, 9.5pt
            color_hex = {
                1: COLORS["primary_dark"],
                2: COLORS["text_body"],
                3: COLORS["text_secondary"],
            }.get(level, COLORS["text_secondary"])

            page_str = str(page_map[heading_text]) if (page_map and heading_text in page_map) else "-"
            p_el.append(self._make_text_run(heading_text, size_half_pt, is_bold, color_hex))
            p_el.append(self._make_tab_run(size_half_pt, False, COLORS["text_muted"]))
            p_el.append(self._make_text_run(page_str, size_half_pt, is_bold, color_hex))

            # En el ultimo parrafo cerramos el campo nativo TOC de Word
            if idx == len(entries) - 1:
                p_el.append(self._make_fld_char_run("end"))

            created_elements.append(p_el)

        # Insertar elementos antes del ancla y eliminar el ancla vacio
        for offset, el in enumerate(created_elements):
            parent.insert(insert_idx + offset, el)
        parent.remove(anchor_el)
        self._toc_finalized = True

    def _make_rpr(self, size_half_pt: int, bold: bool, color_hex: str) -> OxmlElement:
        rPr = OxmlElement("w:rPr")
        rFonts = OxmlElement("w:rFonts")
        for attr in ("ascii", "hAnsi", "cs", "eastAsia"):
            rFonts.set(qn(f"w:{attr}"), FONT_MAIN)
        rPr.append(rFonts)
        if bold:
            rPr.append(OxmlElement("w:b"))
        color = OxmlElement("w:color")
        color.set(qn("w:val"), _validate_hex_color(color_hex))
        rPr.append(color)
        sz = OxmlElement("w:sz")
        sz.set(qn("w:val"), str(size_half_pt))
        rPr.append(sz)
        szCs = OxmlElement("w:szCs")
        szCs.set(qn("w:val"), str(size_half_pt))
        rPr.append(szCs)
        return rPr

    def _make_fld_char_run(self, fld_type: str) -> OxmlElement:
        r = OxmlElement("w:r")
        fld = OxmlElement("w:fldChar")
        fld.set(qn("w:fldCharType"), fld_type)
        r.append(fld)
        return r

    def _make_instr_run(self, instr_text: str) -> OxmlElement:
        r = OxmlElement("w:r")
        instr = OxmlElement("w:instrText")
        instr.set(qn("xml:space"), "preserve")
        instr.text = instr_text
        r.append(instr)
        return r

    def _make_text_run(self, text: str, size_half_pt: int, bold: bool, color_hex: str) -> OxmlElement:
        r = OxmlElement("w:r")
        r.append(self._make_rpr(size_half_pt, bold, color_hex))
        t = OxmlElement("w:t")
        t.set(qn("xml:space"), "preserve")
        t.text = sanitize_text(text)
        r.append(t)
        return r

    def _make_tab_run(self, size_half_pt: int, bold: bool, color_hex: str) -> OxmlElement:
        r = OxmlElement("w:r")
        r.append(self._make_rpr(size_half_pt, bold, color_hex))
        r.append(OxmlElement("w:tab"))
        return r

    # ------------------------------------------------------------------
    # Titulos numerados jerarquicos (1., 1.1., 1.1.1.)
    # ------------------------------------------------------------------

    def add_heading(self, text: str, level: int = 1, numbered: bool = True,
                    page_break: Optional[bool] = None, include_in_toc: bool = True):
        if level not in (1, 2, 3):
            raise ValueError("El nivel de titulo debe ser 1, 2 o 3.")

        clean = sanitize_text(text).strip()
        if numbered:
            if level == 1:
                self._h_counters[0] += 1
                self._h_counters[1] = 0
                self._h_counters[2] = 0
                prefix = f"{self._h_counters[0]}."
            elif level == 2:
                if self._h_counters[0] == 0:
                    self._h_counters[0] = 1
                self._h_counters[1] += 1
                self._h_counters[2] = 0
                prefix = f"{self._h_counters[0]}.{self._h_counters[1]}."
            else:
                if self._h_counters[0] == 0:
                    self._h_counters[0] = 1
                if self._h_counters[1] == 0:
                    self._h_counters[1] = 1
                self._h_counters[2] += 1
                prefix = f"{self._h_counters[0]}.{self._h_counters[1]}.{self._h_counters[2]}."
            full_text = f"{prefix} {clean}"
        else:
            full_text = clean

        p = self.doc.add_paragraph(style=f"Heading {level}")
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.keep_with_next = True
        p.paragraph_format.widow_control = True

        # Salto de pagina automatico antes de cada Titulo 1
        should_break = (level == 1) if page_break is None else page_break
        if should_break:
            p.paragraph_format.page_break_before = True

        size_pt = {1: 16.0, 2: 13.0, 3: 11.0}[level]
        color_hex = {
            1: COLORS["primary_dark"],
            2: COLORS["primary_mid"],
            3: COLORS["accent_teal"],
        }[level]

        run = p.add_run(full_text)
        _set_run_font(run, FONT_MAIN, size_pt, bold=True, color_hex=color_hex, lang=self.lang)

        if level == 1:
            _set_paragraph_bottom_border(p, COLORS["accent_teal"], size_eighths=8, space=4)

        if include_in_toc:
            self.headings.append((full_text, level))

        return p

    # ------------------------------------------------------------------
    # Parrafos de cuerpo (siempre justificados)
    # ------------------------------------------------------------------

    def add_paragraph(self, text: str, bold_prefix: Optional[str] = None,
                      space_after: float = 6.0, italic: bool = False):
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.line_spacing = 1.15
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(space_after)
        p.paragraph_format.widow_control = True

        if bold_prefix:
            rb = p.add_run(sanitize_text(bold_prefix))
            _set_run_font(rb, FONT_MAIN, 10.5, bold=True, color_hex=COLORS["primary_dark"], lang=self.lang)

        _append_rich_runs(p, text, size_pt=10.5, color_hex=COLORS["text_body"], italic=italic)
        return p

    # ------------------------------------------------------------------
    # Listas (justificadas, con soporte para par (concepto, explicacion))
    # ------------------------------------------------------------------

    def add_bullet_list(self, items: Sequence[Union[str, Tuple[str, str]]],
                        indent_level: int = 0) -> None:
        left_cm = 0.75 + indent_level * 0.6
        for idx, item in enumerate(items):
            p = self.doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Cm(left_cm)
            p.paragraph_format.first_line_indent = Cm(-0.38)
            p.paragraph_format.line_spacing = 1.15
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(6.0 if idx == len(items) - 1 else 3.0)
            p.paragraph_format.widow_control = True
            p.paragraph_format.tab_stops.add_tab_stop(Cm(left_cm), WD_TAB_ALIGNMENT.LEFT)

            bullet_char = "•" if indent_level == 0 else "-"
            r_bul = p.add_run(f"{bullet_char}\t")
            _set_run_font(r_bul, FONT_MAIN, 10.5, bold=True, color_hex=COLORS["accent_teal"], lang=self.lang)

            if isinstance(item, tuple):
                lead, desc = item
                lead_clean = sanitize_text(lead).rstrip(":")
                r_lead = p.add_run(f"{lead_clean}: ")
                _set_run_font(r_lead, FONT_MAIN, 10.5, bold=True, color_hex=COLORS["primary_dark"], lang=self.lang)
                _append_rich_runs(p, desc, size_pt=10.5, color_hex=COLORS["text_body"])
            else:
                _append_rich_runs(p, item, size_pt=10.5, color_hex=COLORS["text_body"])

    def add_numbered_list(self, items: Sequence[Union[str, Tuple[str, str]]]) -> None:
        left_cm = 0.85
        for idx, item in enumerate(items, start=1):
            p = self.doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Cm(left_cm)
            p.paragraph_format.first_line_indent = Cm(-0.50)
            p.paragraph_format.line_spacing = 1.15
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(6.0 if idx == len(items) else 3.5)
            p.paragraph_format.widow_control = True
            p.paragraph_format.tab_stops.add_tab_stop(Cm(left_cm), WD_TAB_ALIGNMENT.LEFT)

            r_num = p.add_run(f"{idx}.\t")
            _set_run_font(r_num, FONT_MAIN, 10.5, bold=True, color_hex=COLORS["primary_mid"], lang=self.lang)

            if isinstance(item, tuple):
                lead, desc = item
                lead_clean = sanitize_text(lead).rstrip(":")
                r_lead = p.add_run(f"{lead_clean}: ")
                _set_run_font(r_lead, FONT_MAIN, 10.5, bold=True, color_hex=COLORS["primary_dark"], lang=self.lang)
                _append_rich_runs(p, desc, size_pt=10.5, color_hex=COLORS["text_body"])
            else:
                _append_rich_runs(p, item, size_pt=10.5, color_hex=COLORS["text_body"])

    # ------------------------------------------------------------------
    # Cajas destacadas / Callouts (sin emojis, cuerpo justificado)
    # ------------------------------------------------------------------

    def add_callout(self, body: Union[str, Sequence[str]], variant: str = "nota",
                    title: Optional[str] = None) -> None:
        spec = CALLOUT_STYLES.get(variant.lower(), CALLOUT_STYLES["nota"])
        heading_label = sanitize_text(title).upper() if title else spec["label"]

        tbl = self.doc.add_table(rows=1, cols=1)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        _set_table_borders_none(tbl)
        _set_table_fixed_layout(tbl, [CONTENT_WIDTH_CM])

        row = tbl.rows[0]
        _set_row_cant_split(row)
        cell = row.cells[0]
        _set_cell_shading(cell, spec["fill"])
        _set_cell_margins(cell, top_dxa=130, bottom_dxa=130, left_dxa=200, right_dxa=180)
        _set_cell_borders(
            cell,
            left=("single", 28, spec["border"]),   # 3.5 pt borde izquierdo solido
            top=("single", 4, COLORS["border_light"]),
            right=("single", 4, COLORS["border_light"]),
            bottom=("single", 4, COLORS["border_light"]),
        )

        # Titulo formal del callout
        p_head = cell.paragraphs[0]
        p_head.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p_head.paragraph_format.space_before = Pt(0)
        p_head.paragraph_format.space_after = Pt(4)
        p_head.paragraph_format.keep_with_next = True
        rt = p_head.add_run(heading_label)
        _set_run_font(rt, FONT_MAIN, 9.5, bold=True, color_hex=spec["title_color"], lang=self.lang)

        # Cuerpo justificado
        paragraphs = [body] if isinstance(body, str) else list(body)
        for idx, text in enumerate(paragraphs):
            p = cell.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.line_spacing = 1.15
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0 if idx == len(paragraphs) - 1 else 4)
            p.paragraph_format.widow_control = True
            _append_rich_runs(p, text, size_pt=10.0, color_hex=COLORS["text_body"])

        # Espaciado inferior limpio tras el callout
        p_after = self.doc.add_paragraph()
        p_after.paragraph_format.space_before = Pt(0)
        p_after.paragraph_format.space_after = Pt(6)
        p_after.paragraph_format.line_spacing = Pt(2)

    # ------------------------------------------------------------------
    # Tablas modernas limpias (cabecera azul, zebra suave, pie numerado)
    # ------------------------------------------------------------------

    def add_table(self, headers: Sequence[str], rows: Sequence[Sequence[str]],
                  caption: Optional[str] = None,
                  col_widths: Optional[Sequence[float]] = None,
                  col_alignments: Optional[Sequence[str]] = None,
                  increment_counter: bool = True):
        n_cols = len(headers)
        if n_cols == 0:
            raise ValueError("La tabla debe tener al menos una columna.")

        # Pie numerado obligatorio encima de la tabla (si se proporciona caption)
        if caption:
            if increment_counter:
                self._table_count += 1
            p_cap = self.doc.add_paragraph()
            p_cap.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p_cap.paragraph_format.space_before = Pt(8)
            p_cap.paragraph_format.space_after = Pt(4)
            p_cap.paragraph_format.keep_with_next = True
            if increment_counter:
                r_lbl = p_cap.add_run(f"Tabla {self._table_count}: ")
                _set_run_font(r_lbl, FONT_MAIN, 9.5, bold=True, color_hex=COLORS["primary_dark"], lang=self.lang)
            r_desc = p_cap.add_run(sanitize_text(caption))
            _set_run_font(r_desc, FONT_MAIN, 9.5, bold=False, italic=True,
                          color_hex=COLORS["text_secondary"], lang=self.lang)

        # Calcular anchos proporcionales si no se especifican
        if col_widths is None:
            weights = []
            for c_idx in range(n_cols):
                max_len = max([len(str(headers[c_idx]))] + [len(str(r[c_idx])) for r in rows if c_idx < len(r)])
                weights.append(min(max(max_len, 8), 45))
            total_w = sum(weights)
            col_widths = [round(CONTENT_WIDTH_CM * w / total_w, 2) for w in weights]
            # Ajustar redondeo para sumar exactamente CONTENT_WIDTH_CM
            diff = round(CONTENT_WIDTH_CM - sum(col_widths), 2)
            col_widths[-1] = round(col_widths[-1] + diff, 2)

        # Detectar alineacion por columna (texto izquierda, numeros derecha)
        if col_alignments is None:
            col_alignments = []
            for c_idx in range(n_cols):
                vals = [str(r[c_idx]) for r in rows if c_idx < len(r) and str(r[c_idx]).strip()]
                if vals and sum(_is_numeric_cell(v) for v in vals) >= max(1, int(0.7 * len(vals))):
                    col_alignments.append("right")
                else:
                    col_alignments.append("left")

        align_map = {
            "left": WD_ALIGN_PARAGRAPH.LEFT,
            "right": WD_ALIGN_PARAGRAPH.RIGHT,
            "center": WD_ALIGN_PARAGRAPH.CENTER,
        }

        tbl = self.doc.add_table(rows=1 + len(rows), cols=n_cols)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        _set_table_borders_none(tbl)
        _set_table_fixed_layout(tbl, col_widths)

        # Fila de cabecera (repetible en saltos de pagina, rejilla completa solida)
        hdr_row = tbl.rows[0]
        _set_row_header(hdr_row)
        _set_row_cant_split(hdr_row)
        for c_idx, h_text in enumerate(headers):
            cell = hdr_row.cells[c_idx]
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            _set_cell_shading(cell, COLORS["primary_dark"])
            _set_cell_margins(cell, top_dxa=105, bottom_dxa=105, left_dxa=120, right_dxa=120)
            left_bdr = ("single", 8, COLORS["table_border_outer"]) if c_idx == 0 else ("single", 4, COLORS["primary_mid"])
            right_bdr = ("single", 8, COLORS["table_border_outer"]) if c_idx == n_cols - 1 else ("single", 4, COLORS["primary_mid"])
            _set_cell_borders(
                cell,
                top=("single", 8, COLORS["table_border_outer"]),
                bottom=("single", 8, COLORS["table_border_outer"]),
                left=left_bdr,
                right=right_bdr,
            )
            p = cell.paragraphs[0]
            p.alignment = align_map.get(col_alignments[c_idx], WD_ALIGN_PARAGRAPH.LEFT)
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.08
            r = p.add_run(sanitize_text(str(h_text)))
            _set_run_font(r, FONT_MAIN, 9.5, bold=True, color_hex=COLORS["white"], lang=self.lang)

        # Filas de datos (rejilla completa solida horizontal y vertical)
        for r_idx, row_vals in enumerate(rows):
            row = tbl.rows[r_idx + 1]
            _set_row_cant_split(row)
            fill = COLORS["zebra_fill"] if r_idx % 2 == 1 else COLORS["white"]
            is_last = r_idx == len(rows) - 1
            top_bdr = ("single", 4, COLORS["table_border"])
            bottom_bdr = ("single", 8, COLORS["table_border_outer"]) if is_last else ("single", 4, COLORS["table_border"])

            for c_idx in range(n_cols):
                val = str(row_vals[c_idx]) if c_idx < len(row_vals) else ""
                cell = row.cells[c_idx]
                cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
                _set_cell_shading(cell, fill)
                _set_cell_margins(cell, top_dxa=85, bottom_dxa=85, left_dxa=120, right_dxa=120)
                left_bdr = ("single", 8, COLORS["table_border_outer"]) if c_idx == 0 else ("single", 4, COLORS["table_border"])
                right_bdr = ("single", 8, COLORS["table_border_outer"]) if c_idx == n_cols - 1 else ("single", 4, COLORS["table_border"])
                _set_cell_borders(
                    cell,
                    top=top_bdr,
                    bottom=bottom_bdr,
                    left=left_bdr,
                    right=right_bdr,
                )
                p = cell.paragraphs[0]
                p.alignment = align_map.get(col_alignments[c_idx], WD_ALIGN_PARAGRAPH.LEFT)
                p.paragraph_format.space_before = Pt(0)
                p.paragraph_format.space_after = Pt(0)
                p.paragraph_format.line_spacing = 1.1
                _append_rich_runs(p, val, size_pt=9.2, color_hex=COLORS["text_body"])

        # Espaciado inferior tras la tabla
        p_sp = self.doc.add_paragraph()
        p_sp.paragraph_format.space_before = Pt(0)
        p_sp.paragraph_format.space_after = Pt(6)
        p_sp.paragraph_format.line_spacing = Pt(2)

        return tbl

    # ------------------------------------------------------------------
    # Figuras (graficos y diagramas con pie numerado obligatorio)
    # ------------------------------------------------------------------

    def add_figure(self, image_path: str, caption: str, width_cm: float = 14.8) -> None:
        if not os.path.isfile(image_path):
            raise FileNotFoundError(f"Imagen no encontrada: {image_path}")

        self._figure_count += 1

        p_img = self.doc.add_paragraph()
        p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img.paragraph_format.space_before = Pt(8)
        p_img.paragraph_format.space_after = Pt(4)
        p_img.paragraph_format.keep_with_next = True
        p_img.add_run().add_picture(image_path, width=Cm(min(width_cm, CONTENT_WIDTH_CM)))

        p_cap = self.doc.add_paragraph()
        p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_cap.paragraph_format.space_before = Pt(0)
        p_cap.paragraph_format.space_after = Pt(10)
        r_lbl = p_cap.add_run(f"Figura {self._figure_count}: ")
        _set_run_font(r_lbl, FONT_MAIN, 9.2, bold=True, color_hex=COLORS["primary_dark"], lang=self.lang)
        r_desc = p_cap.add_run(sanitize_text(caption))
        _set_run_font(r_desc, FONT_MAIN, 9.2, bold=False, italic=True,
                      color_hex=COLORS["text_secondary"], lang=self.lang)

    # ------------------------------------------------------------------
    # Bloques de codigo / comandos (solo documentos tecnicos)
    # ------------------------------------------------------------------

    def add_code_block(self, code: str, title: Optional[str] = None) -> None:
        clean_code = sanitize_text(code).strip("\n")

        tbl = self.doc.add_table(rows=1, cols=1)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        _set_table_borders_none(tbl)
        _set_table_fixed_layout(tbl, [CONTENT_WIDTH_CM])

        row = tbl.rows[0]
        if len(clean_code.splitlines()) <= 24:
            _set_row_cant_split(row)

        cell = row.cells[0]
        _set_cell_shading(cell, COLORS["code_bg"])
        _set_cell_margins(cell, top_dxa=110, bottom_dxa=110, left_dxa=180, right_dxa=150)
        _set_cell_borders(
            cell,
            left=("single", 20, COLORS["accent_teal"]),
            top=("single", 4, COLORS["border_light"]),
            right=("single", 4, COLORS["border_light"]),
            bottom=("single", 4, COLORS["border_light"]),
        )

        first = True
        if title:
            pt = cell.paragraphs[0]
            pt.alignment = WD_ALIGN_PARAGRAPH.LEFT
            pt.paragraph_format.space_before = Pt(0)
            pt.paragraph_format.space_after = Pt(4)
            pt.paragraph_format.keep_with_next = True
            rt = pt.add_run(sanitize_text(title))
            _set_run_font(rt, FONT_MAIN, 8.5, bold=True, color_hex=COLORS["text_muted"], lang=self.lang)
            first = False

        p_code = cell.paragraphs[0] if first else cell.add_paragraph()
        p_code.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p_code.paragraph_format.space_before = Pt(0)
        p_code.paragraph_format.space_after = Pt(0)
        p_code.paragraph_format.line_spacing = 1.12
        r_code = p_code.add_run(clean_code)
        _set_run_font(r_code, FONT_CODE, 8.6, bold=False, color_hex=COLORS["code_text"], lang="en-US")

        p_sp = self.doc.add_paragraph()
        p_sp.paragraph_format.space_before = Pt(0)
        p_sp.paragraph_format.space_after = Pt(6)
        p_sp.paragraph_format.line_spacing = Pt(2)

    # ------------------------------------------------------------------
    # Glosario y Referencias
    # ------------------------------------------------------------------

    def add_glossary_table(self, terms: Sequence[Tuple[str, str]],
                           caption: str = "Glosario de términos técnicos y acrónimos") -> None:
        self.add_table(
            headers=["Término / Acrónimo", "Definición"],
            rows=[(t, d) for t, d in terms],
            caption=caption,
            col_widths=[4.4, 11.6],
            col_alignments=["left", "left"],
        )

    def add_references(self, references: Sequence[str]) -> None:
        for idx, ref in enumerate(references, start=1):
            p = self.doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.left_indent = Cm(0.95)
            p.paragraph_format.first_line_indent = Cm(-0.95)
            p.paragraph_format.line_spacing = 1.15
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(4.5)
            p.paragraph_format.widow_control = True
            p.paragraph_format.tab_stops.add_tab_stop(Cm(0.95), WD_TAB_ALIGNMENT.LEFT)

            r_num = p.add_run(f"[{idx}]\t")
            _set_run_font(r_num, FONT_MAIN, 9.8, bold=True, color_hex=COLORS["primary_dark"], lang=self.lang)
            _append_rich_runs(p, ref, size_pt=9.8, color_hex=COLORS["text_body"])

    # ------------------------------------------------------------------
    # Guardado final
    # ------------------------------------------------------------------

    def save(self, output_path: str, toc_page_map: Optional[Dict[str, int]] = None) -> str:
        self._build_toc_paragraphs(page_map=toc_page_map)
        out_dir = os.path.dirname(os.path.abspath(output_path))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        self.doc.save(output_path)
        return os.path.abspath(output_path)

"""
Auditoria automatica, actualizacion de numeros reales del Indice (TOC) y renderizado
de vista previa PDF/PNG para documentos generados con la skill docx-generator.

Uso:
    python qa_verify.py ruta/al/documento.docx [--update-toc] [--render-preview]
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn


W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
MAX_XML_BYTES = 25 * 1024 * 1024       # 25 MiB por miembro XML
MAX_TOTAL_XML_BYTES = 100 * 1024 * 1024  # 100 MiB acumulados entre partes auditadas
MAX_BODY_PARAGRAPH_WORDS = 130         # Alineado con SKILL.md
CALLOUT_FILLS = {"F0F6FC", "F0FDFA", "FFFBEB", "FEF2F2"}
CODE_BLOCK_FILL = "F8FAFC"
KEY_VALUE_FILLS = {"FFFFFF", "F4F7FA"}

try:
    from defusedxml import ElementTree as _DefusedET  # type: ignore
except ImportError:
    _DefusedET = None

# Patrones de emojis/pictogramas no permitidos en documentos formales
EMOJI_PATTERN = re.compile(
    "["
    "\U0001F300-\U0001F5FF"
    "\U0001F600-\U0001F64F"
    "\U0001F680-\U0001F6FF"
    "\U0001F700-\U0001F77F"
    "\U0001F780-\U0001F7FF"
    "\U0001F800-\U0001F8FF"
    "\U0001F900-\U0001F9FF"
    "\U0001FA00-\U0001FAFF"
    "\U00002702-\U000027B0"
    "]+",
    flags=re.UNICODE,
)

# Clichés tipicos de relleno de IA prohibidos
BANNED_AI_CLICHES = [
    "en el vertiginoso mundo actual",
    "en el dinámico panorama",
    "en el dinamico panorama",
    "cabe destacar que",
    "es fundamental señalar que",
    "es fundamental senalar que",
    "sin lugar a dudas",
    "cambio de paradigma sin precedentes",
    "en conclusión, podemos afirmar que",
    "en conclusion, podemos afirmar que",
    "un viaje transformador",
]


def _contains_forbidden_dtd(xml_bytes: bytes) -> bool:
    """Detecta declaraciones <!DOCTYPE / <!ENTITY en UTF-8, ASCII o UTF-16/UTF-32."""
    lower_raw = xml_bytes.lower()
    if b"<!doctype" in lower_raw or b"<!entity" in lower_raw:
        return True
    if xml_bytes.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        decoded = xml_bytes.decode("utf-32", errors="ignore").lower()
    elif xml_bytes.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in xml_bytes[:128]:
        try:
            decoded = xml_bytes.decode("utf-16", errors="ignore").lower()
        except Exception:
            decoded = xml_bytes.replace(b"\x00", b"").decode("latin-1", errors="ignore").lower()
    else:
        return False
    return "<!doctype" in decoded or "<!entity" in decoded


def _parse_xml_safe(xml_bytes: bytes, member_name: str = "<xml>"):
    """Parsea XML bloqueando zip-bombs (>25 MiB), DTD y entidades externas."""
    if len(xml_bytes) > MAX_XML_BYTES:
        raise ValueError(
            f"[{member_name}] Miembro XML supera el limite de seguridad "
            f"({len(xml_bytes)} > {MAX_XML_BYTES} bytes)."
        )
    if _contains_forbidden_dtd(xml_bytes):
        raise ValueError(
            f"[{member_name}] Declaracion <!DOCTYPE o <!ENTITY prohibida en XML."
        )
    if _DefusedET is not None:
        return _DefusedET.fromstring(
            xml_bytes, forbid_dtd=True, forbid_entities=True, forbid_external=True
        )
    return ET.fromstring(xml_bytes)


def _read_zip_member_safe(zf: zipfile.ZipFile, info: zipfile.ZipInfo,
                          max_bytes: int = MAX_XML_BYTES) -> bytes:
    """Lee un miembro ZIP de forma acotada para evitar zip-bombs."""
    if info.file_size > max_bytes:
        raise ValueError(
            f"[{info.filename}] Tamano declarado excede el limite de seguridad "
            f"({info.file_size} > {max_bytes} bytes)."
        )
    with zf.open(info, "r") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(
            f"[{info.filename}] Tamano real descomprimido excede el limite de seguridad "
            f"({max_bytes} bytes)."
        )
    return data


def _extract_all_xml_text(docx_path: str) -> List[Tuple[str, str]]:
    """Extrae (nombre_parte, texto) de document.xml, headers, footers, notas, comments y core.xml."""
    parts: List[Tuple[str, str]] = []
    total_bytes = 0
    word_keys = ("document.xml", "header", "footer", "footnotes", "endnotes", "comments.xml")

    with zipfile.ZipFile(docx_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            is_word_part = name.startswith("word/") and name.endswith(".xml") and any(k in name for k in word_keys)
            is_core_part = name == "docProps/core.xml"
            if not (is_word_part or is_core_part):
                continue

            remaining = MAX_TOTAL_XML_BYTES - total_bytes
            if remaining <= 0:
                raise ValueError(
                    f"El contenido XML acumulado supera el limite de seguridad ({MAX_TOTAL_XML_BYTES} bytes)."
                )
            xml_bytes = _read_zip_member_safe(zf, info, max_bytes=min(MAX_XML_BYTES, remaining))
            total_bytes += len(xml_bytes)

            root = _parse_xml_safe(xml_bytes, member_name=name)
            if is_core_part:
                texts = [el.text.strip() for el in root.iter() if el.text and el.text.strip()]
                parts.append((name, " ".join(texts)))
            else:
                texts = [el.text for el in root.iter(f"{{{W_NS}}}t") if el.text]
                parts.append((name, "".join(texts)))
    return parts


def _get_cell_fill(cell) -> Optional[str]:
    """Devuelve el color de relleno hex en mayusculas de una celda, o None."""
    tcPr = cell._tc.find(qn("w:tcPr"))
    if tcPr is None:
        return None
    shd = tcPr.find(qn("w:shd"))
    if shd is None:
        return None
    fill = shd.get(qn("w:fill"))
    if not fill or fill.lower() == "auto":
        return None
    return fill.strip().lstrip("#").upper()


def _is_data_table(tbl) -> bool:
    """Distingue tablas de datos (cabecera solida coloreada) de tablas clave-valor de portada/ficha."""
    if len(tbl.rows) < 2 or len(tbl.columns) < 2:
        return False
    header_fills = {_get_cell_fill(c) for c in tbl.rows[0].cells}
    if len(header_fills) != 1:
        return False
    fill = next(iter(header_fills))
    return fill is not None and fill not in KEY_VALUE_FILLS


def audit_docx(docx_path: str) -> Dict:
    """Ejecuta auditoria tipografica, editorial y de maquetacion sobre el .docx."""
    errors: List[str] = []
    warnings: List[str] = []
    stats: Dict[str, int] = {
        "headings": 0,
        "body_paragraphs": 0,
        "justified_body": 0,
        "callout_paragraphs": 0,
        "tables": 0,
        "images": 0,
        "table_captions": 0,
        "figure_captions": 0,
    }

    # 1. Comprobacion XML completa: rayas prohibidas y emojis
    for part_name, text in _extract_all_xml_text(docx_path):
        if "\u2014" in text:
            errors.append(f"[{part_name}] Contiene raya larga '—' (U+2014). Sustituir por '-'.")
        if "\u2013" in text:
            errors.append(f"[{part_name}] Contiene semirraya '–' (U+2013). Sustituir por '-'.")
        emojis = EMOJI_PATTERN.findall(text)
        if emojis:
            errors.append(f"[{part_name}] Contiene emojis no permitidos: {set(emojis)}")

        lower_text = text.lower()
        for cliche in BANNED_AI_CLICHES:
            if cliche in lower_text:
                warnings.append(f"[{part_name}] Cliché de relleno detectado: '{cliche}'.")

    # 2. Comprobacion estructural con python-docx
    doc = Document(docx_path)
    for p in doc.paragraphs:
        txt = p.text.strip()
        if not txt:
            continue
        style_name = p.style.name if p.style else ""

        if style_name.startswith("Heading"):
            stats["headings"] += 1
            if not p.paragraph_format.keep_with_next and not p.style.paragraph_format.keep_with_next:
                warnings.append(f"Titulo sin keep_with_next: '{txt[:60]}'")
        elif re.match(r"^Tabla \d+:", txt):
            stats["table_captions"] += 1
        elif re.match(r"^Figura \d+:", txt):
            stats["figure_captions"] += 1
        elif "\t" in txt and re.search(r"\t(\d+|-)$", txt):
            # Entrada del indice TOC
            continue
        else:
            words = txt.split()
            if len(words) >= 12:
                stats["body_paragraphs"] += 1
                eff_align = p.alignment if p.alignment is not None else p.style.paragraph_format.alignment
                if eff_align == WD_ALIGN_PARAGRAPH.JUSTIFY:
                    stats["justified_body"] += 1
                if len(words) > MAX_BODY_PARAGRAPH_WORDS:
                    warnings.append(f"Parrafo largo ({len(words)} palabras): '{txt[:65]}...'")

    # Contar imagenes embebidas
    stats["images"] = len(doc.inline_shapes)

    # Revisar tablas (cantSplit, tblHeader en tablas de datos y longitud en callouts)
    for idx, tbl in enumerate(doc.tables, start=1):
        stats["tables"] += 1
        if len(tbl.rows) == 1 and len(tbl.columns) == 1:
            cell = tbl.rows[0].cells[0]
            fill = _get_cell_fill(cell)
            if fill == CODE_BLOCK_FILL:
                continue
            if fill in CALLOUT_FILLS:
                for p_idx, cp in enumerate(cell.paragraphs):
                    ctxt = cp.text.strip()
                    if not ctxt:
                        continue
                    # Omitir etiqueta superior del callout (ej. "NOTA", "IMPORTANTE")
                    if p_idx == 0 and ctxt.isupper() and len(ctxt.split()) <= 5:
                        continue
                    cwords = ctxt.split()
                    if len(cwords) >= 12:
                        stats["callout_paragraphs"] += 1
                        ceff = cp.alignment if cp.alignment is not None else cp.style.paragraph_format.alignment
                        if ceff != WD_ALIGN_PARAGRAPH.JUSTIFY:
                            warnings.append(
                                f"Callout #{idx} parrafo sin justificar: '{ctxt[:60]}...'"
                            )
                    if len(cwords) > MAX_BODY_PARAGRAPH_WORDS:
                        warnings.append(
                            f"Callout #{idx} parrafo largo ({len(cwords)} palabras): '{ctxt[:65]}...'"
                        )
            continue

        if len(tbl.rows) >= 2 and len(tbl.columns) >= 2:
            for r_i, row in enumerate(tbl.rows):
                trPr = row._tr.find(qn("w:trPr"))
                if trPr is None or trPr.find(qn("w:cantSplit")) is None:
                    warnings.append(f"Tabla #{idx} fila {r_i + 1} sin proteccion cantSplit.")
            if _is_data_table(tbl):
                hdr_trPr = tbl.rows[0]._tr.find(qn("w:trPr"))
                if hdr_trPr is None or hdr_trPr.find(qn("w:tblHeader")) is None:
                    warnings.append(f"Tabla #{idx} fila de cabecera sin proteccion tblHeader.")

    if stats["body_paragraphs"] > 0:
        ratio = stats["justified_body"] / stats["body_paragraphs"]
        if ratio < 0.90:
            errors.append(
                f"Solo {stats['justified_body']}/{stats['body_paragraphs']} parrafos de cuerpo "
                f"estan justificados ({ratio:.0%})."
            )

    if stats["images"] > 0 and stats["figure_captions"] < stats["images"]:
        warnings.append(
            f"Hay {stats['images']} imagenes pero solo {stats['figure_captions']} pies 'Figura N:'."
        )

    return {"errors": errors, "warnings": warnings, "stats": stats}


# ---------------------------------------------------------------------------
# Conversion a PDF (ONLYOFFICE x2t / LibreOffice / Word COM)
# ---------------------------------------------------------------------------

def _find_converter() -> Tuple[Optional[str], Optional[str]]:
    # 1. ONLYOFFICE x2t.exe (muy fiel a OOXML y rapido en Windows)
    x2t_candidates = [
        r"C:\Program Files\ONLYOFFICE\DesktopEditors\converter\x2t.exe",
        r"C:\Program Files (x86)\ONLYOFFICE\DesktopEditors\converter\x2t.exe",
    ]
    for path in x2t_candidates:
        if os.path.isfile(path):
            return ("x2t", path)

    # 2. LibreOffice soffice
    for cmd in ("soffice", "soffice.exe", r"C:\Program Files\LibreOffice\program\soffice.exe"):
        found = shutil.which(cmd) or (cmd if os.path.isfile(cmd) else None)
        if found:
            return ("soffice", found)

    return (None, None)


def convert_docx_to_pdf(docx_path: str, pdf_path: str) -> Tuple[bool, str]:
    kind, exe = _find_converter()
    if not kind or not exe:
        return (False, "No se encontro motor de conversion a PDF (ONLYOFFICE x2t ni LibreOffice).")

    docx_abs = os.path.abspath(docx_path)
    pdf_abs = os.path.abspath(pdf_path)
    os.makedirs(os.path.dirname(pdf_abs), exist_ok=True)

    if kind == "x2t":
        from xml.sax.saxutils import escape as xml_escape

        allfonts_candidates = [
            os.path.expandvars(r"%LOCALAPPDATA%\ONLYOFFICE\DesktopEditors\data\fonts\AllFonts.js"),
            r"C:\Program Files\ONLYOFFICE\DesktopEditors\editors\sdkjs\common\AllFonts.js",
        ]
        allfonts_path = next((p for p in allfonts_candidates if os.path.isfile(p)), "")
        font_dir = r"C:\Windows\Fonts"

        with tempfile.TemporaryDirectory(prefix="docx_x2t_") as tmp_dir:
            params_xml = os.path.join(tmp_dir, "params.xml")
            xml_lines = [
                '<?xml version="1.0" encoding="utf-8"?>',
                "<TaskQueueDataConvert>",
                f"  <m_sFileFrom>{xml_escape(docx_abs)}</m_sFileFrom>",
                f"  <m_sFileTo>{xml_escape(pdf_abs)}</m_sFileTo>",
                f"  <m_sFontDir>{xml_escape(font_dir)}</m_sFontDir>",
                f"  <m_sTempDir>{xml_escape(tmp_dir)}</m_sTempDir>",
                "  <m_nFormatFrom>65</m_nFormatFrom>",
                "  <m_nFormatTo>513</m_nFormatTo>",
            ]
            if allfonts_path:
                xml_lines.insert(4, f"  <m_sAllFontsPath>{xml_escape(allfonts_path)}</m_sAllFontsPath>")
            xml_lines.append("</TaskQueueDataConvert>")

            with open(params_xml, "w", encoding="utf-8") as fh:
                fh.write("\n".join(xml_lines))

            proc = subprocess.run(
                [exe, params_xml],
                cwd=os.path.dirname(exe),
                capture_output=True,
                text=True,
                timeout=120,
            )
            if proc.returncode == 0 and os.path.isfile(pdf_abs):
                return (True, f"PDF generado con ONLYOFFICE x2t: {pdf_abs}")
            return (False, f"Error en x2t (codigo {proc.returncode}): {proc.stderr or proc.stdout}")

    if kind == "soffice":
        with tempfile.TemporaryDirectory(prefix="docx_lo_") as tmp_dir:
            proc = subprocess.run(
                [exe, "--headless", "--convert-to", "pdf", "--outdir", tmp_dir, docx_abs],
                capture_output=True, text=True, timeout=120,
            )
            expected = os.path.join(tmp_dir, Path(docx_abs).stem + ".pdf")
            if proc.returncode == 0 and os.path.isfile(expected):
                shutil.copyfile(expected, pdf_abs)
                return (True, f"PDF generado con LibreOffice: {pdf_abs}")
            return (False, f"Error en LibreOffice (codigo {proc.returncode}): {proc.stderr or proc.stdout}")

    return (False, "Motor no soportado.")


# ---------------------------------------------------------------------------
# Extraccion de paginas reales desde el PDF y actualizacion del Indice TOC
# ---------------------------------------------------------------------------

def _normalize_search(s: str) -> str:
    """Elimina espacios y unifica minusculas para coincidir de forma robusta con PDFs de ONLYOFFICE/Word."""
    return re.sub(r"\s+", "", s).lower()


def extract_heading_pages_from_pdf(docx_path: str, pdf_path: str) -> Tuple[Dict[str, int], int, List[str]]:
    """Busca en el PDF renderizado la pagina exacta de cada Heading 1/2/3 del .docx."""
    try:
        from pypdf import PdfReader
    except ImportError:
        return ({}, 0, ["pypdf no esta instalado; no se pudieron calcular paginas reales del indice."])

    doc = Document(docx_path)
    headings = [p.text.strip() for p in doc.paragraphs if p.style and p.style.name.startswith("Heading") and p.text.strip()]

    reader = PdfReader(pdf_path)
    num_pages = len(reader.pages)
    page_texts: List[str] = []
    layout_notes: List[str] = []

    for idx, page in enumerate(reader.pages, start=1):
        txt = page.extract_text() or ""
        norm_txt = _normalize_search(txt)
        page_texts.append(norm_txt)
        if idx > 1 and len(norm_txt) < 75:
            layout_notes.append(f"Pagina {idx} casi vacia ({len(norm_txt)} caracteres visibles).")

    # Identificar paginas del indice para empezar a buscar los encabezados reales despues de ellas
    toc_pages = set()
    for idx, pt in enumerate(page_texts, start=1):
        if "índicedecontenidos" in pt or "indicedecontenidos" in pt:
            toc_pages.add(idx)

    page_map: Dict[str, int] = {}
    search_start = max(toc_pages) + 1 if toc_pages else 2

    for h in headings:
        norm_h = _normalize_search(h)
        found_page = None
        for p_num in range(search_start, num_pages + 1):
            if norm_h in page_texts[p_num - 1]:
                found_page = p_num
                break
        if found_page is None:
            prefix = norm_h[:28]
            for p_num in range(search_start, num_pages + 1):
                if prefix and prefix in page_texts[p_num - 1]:
                    found_page = p_num
                    break
        if found_page is not None:
            page_map[h] = found_page

    return (page_map, num_pages, layout_notes)


def patch_toc_pages_in_docx(docx_path: str, page_map: Dict[str, int]) -> int:
    """Actualiza los numeros de pagina cacheados dentro del campo TOC nativo del .docx."""
    if not page_map:
        return 0

    doc = Document(docx_path)
    in_toc_result = False
    updated = 0

    for p in doc.paragraphs:
        xml_str = p._p.xml
        if "TOC \\o" in xml_str:
            in_toc_result = True

        if in_toc_result:
            # Recolectar runs con texto de esta entrada TOC
            text_runs = [r for r in p.runs if r.text and r.text.strip()]
            if len(text_runs) >= 2:
                title_candidate = text_runs[0].text.strip()
                if title_candidate in page_map:
                    text_runs[-1].text = str(page_map[title_candidate])
                    updated += 1

        if 'w:fldCharType="end"' in xml_str and in_toc_result:
            in_toc_result = False

    if updated > 0:
        doc.save(docx_path)
    return updated


def main() -> int:
    parser = argparse.ArgumentParser(description="Auditoria y verificacion visual de documentos .docx")
    parser.add_argument("docx_path", help="Ruta al archivo .docx a verificar")
    parser.add_argument("--update-toc", action="store_true", help="Actualiza paginas reales del indice via PDF")
    parser.add_argument("--render-preview", action="store_true", help="Mantiene el PDF de vista previa junto al .docx")
    parser.add_argument("--pdf-out", default=None, help="Ruta opcional para el PDF de vista previa")
    args = parser.parse_args()

    docx_path = os.path.abspath(args.docx_path)
    if not os.path.isfile(docx_path):
        print(f"[ERROR] Archivo no encontrado: {docx_path}")
        return 1

    print(f"=== Auditoria QA: {docx_path} ===")
    report = audit_docx(docx_path)
    s = report["stats"]
    print(
        f"Resumen: {s['headings']} titulos | {s['body_paragraphs']} parrafos cuerpo "
        f"({s['justified_body']} justificados) | {s['tables']} tablas ({s['table_captions']} pies) | "
        f"{s['images']} figuras ({s['figure_captions']} pies)"
    )

    if report["errors"]:
        print("\n[ERRORES CRITICOS]")
        for e in report["errors"]:
            print(f"  - {e}")
    else:
        print("[OK] Cero errores criticos (sin '—'/'–', sin emojis, justificacion correcta).")

    if report["warnings"]:
        print("\n[ADVERTENCIAS]")
        for w in report["warnings"]:
            print(f"  - {w}")

    # Conversion PDF / actualizacion TOC
    if args.update_toc or args.render_preview or args.pdf_out:
        keep_pdf = bool(args.render_preview or args.pdf_out)
        tmp_ctx = None if keep_pdf else tempfile.TemporaryDirectory(prefix="docx_qa_")
        try:
            if keep_pdf:
                pdf_target = (
                    os.path.abspath(args.pdf_out)
                    if args.pdf_out
                    else str(Path(docx_path).with_suffix(".preview.pdf"))
                )
            else:
                pdf_target = os.path.join(tmp_ctx.name, Path(docx_path).stem + ".preview.pdf")

            ok, msg = convert_docx_to_pdf(docx_path, pdf_target)
            print(f"\n[Conversion PDF] {msg}")

            if ok:
                page_map, num_pages, layout_notes = extract_heading_pages_from_pdf(docx_path, pdf_target)
                print(f"[Paginas detectadas] Total: {num_pages} paginas | Titulos mapeados: {len(page_map)}/{s['headings']}")

                if args.update_toc and page_map:
                    updated = patch_toc_pages_in_docx(docx_path, page_map)
                    print(f"[Indice TOC] Actualizadas {updated} entradas con numeros de pagina reales.")
                    # Segunda pasada de PDF para que el preview/verificacion refleje los numeros ya actualizados
                    ok2, _msg2 = convert_docx_to_pdf(docx_path, pdf_target)
                    if ok2:
                        _, num_pages2, layout_notes = extract_heading_pages_from_pdf(docx_path, pdf_target)
                        if keep_pdf:
                            print(f"[PDF actualizado] Total final: {num_pages2} paginas -> {pdf_target}")
                        else:
                            print(f"[PDF verificado] Total final: {num_pages2} paginas (temporal limpiado al finalizar).")

                if layout_notes:
                    print("\n[ALERTAS DE PAGINACION]")
                    for note in layout_notes:
                        print(f"  - {note}")
                else:
                    print("[OK] Sin paginas vacias o cortes anomalos detectados en el PDF.")
        finally:
            if tmp_ctx is not None:
                tmp_ctx.cleanup()

    return 1 if report["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())

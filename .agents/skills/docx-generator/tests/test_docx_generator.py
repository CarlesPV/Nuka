"""Pruebas de regresion para la skill docx-generator."""

from __future__ import annotations

import io
import os
import sys
import zipfile
from pathlib import Path
from unittest import mock

import numpy as np
import pytest
from docx import Document
from docx.oxml.ns import qn

SKILL_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SKILL_ROOT / "scripts"))

import chart_utils  # noqa: E402
import docx_builder  # noqa: E402
import qa_verify  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Formato numerico espanol en chart_utils
# ---------------------------------------------------------------------------

def test_format_es_number_and_charts(tmp_path: Path) -> None:
    assert chart_utils._format_es_number(1234.5) == "1.234,5"
    assert chart_utils._format_es_number(1234.0) == "1.234"
    assert chart_utils._format_es_number(1000.04) == "1.000"
    assert chart_utils._format_es_number(-0.01) == "0"
    assert chart_utils._format_es_number(-1234.5, " EUR") == "-1.234,5 EUR"
    assert chart_utils._format_es_number(np.float64(2500.3), "%") == "2.500,3%"
    assert chart_utils._format_es_number(np.int64(1500000)) == "1.500.000"

    assert chart_utils._format_es_tick(1000.0, 0) == "1.000"
    assert chart_utils._format_es_tick(1234.5, 0) == "1.234,5"
    assert chart_utils._format_es_tick(0.25, 0) == "0,25"

    bar_path = tmp_path / "bar.png"
    line_path = tmp_path / "line.png"
    chart_utils.create_grouped_bar_chart(
        ["A", "B"],
        {"S1": [1234.5, 0.0]},
        "Barras",
        "Valor",
        str(bar_path),
    )
    chart_utils.create_line_trend_chart(
        ["T1", "T2"],
        {"S1": [1234.5, 2500.0]},
        "Lineas",
        "Valor",
        str(line_path),
    )
    assert bar_path.is_file() and bar_path.stat().st_size > 0
    assert line_path.is_file() and line_path.stat().st_size > 0


# ---------------------------------------------------------------------------
# 2. Seguridad anti-inyeccion hex XML en docx_builder
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_color",
    [
        'FFFFFF"/><w:r/><w:shd w:fill="000000',
        "12345",
        "1234567",
        "GGGGGG",
        "",
        "red",
    ],
)
def test_validate_hex_color_blocks_injection(bad_color: str) -> None:
    builder = docx_builder.DocxBuilder()
    tbl = builder.doc.add_table(rows=1, cols=1)
    cell = tbl.rows[0].cells[0]
    p = builder.doc.add_paragraph("texto")

    with pytest.raises(ValueError):
        docx_builder._validate_hex_color(bad_color)
    with pytest.raises(ValueError):
        docx_builder._set_cell_shading(cell, bad_color)
    with pytest.raises(ValueError):
        docx_builder._set_paragraph_bottom_border(p, bad_color)
    with pytest.raises(ValueError):
        docx_builder._set_paragraph_top_border(p, bad_color)
    with pytest.raises(ValueError):
        docx_builder._set_cell_borders(cell, left=("single", 4, bad_color))


# ---------------------------------------------------------------------------
# 3. Unidades numericas en tablas
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "val",
    [
        "454.000 EUR",
        "1.250,5 USD",
        "+12,5 pp",
        "365 d",
        "2 a",
        "64 KiB",
        "512 MiB",
        "16 GiB",
        "85,2 tok/s",
        "-40,1%",
        "120 ms",
    ],
)
def test_is_numeric_cell_extended_units(val: str) -> None:
    assert docx_builder._is_numeric_cell(val) is True


@pytest.mark.parametrize(
    "val",
    ["-", "", "2 a 3", "100 usuarios", "v1.0", "12abc", "N/A"],
)
def test_is_numeric_cell_rejects_text(val: str) -> None:
    assert docx_builder._is_numeric_cell(val) is False


# ---------------------------------------------------------------------------
# 4. Pie de pagina 'Pagina X' (sin NUMPAGES) y docstring coherente
# ---------------------------------------------------------------------------

def test_footer_page_only_and_docstring(tmp_path: Path) -> None:
    assert "Pagina X de Y" not in (docx_builder.__doc__ or "")
    assert "Pagina X" in (docx_builder.__doc__ or "")

    builder = docx_builder.DocxBuilder()
    builder.setup_header_footer("Informe de prueba", footer_left="IGNORADO", version_tag="v1.0")
    out = tmp_path / "footer.docx"
    builder.save(str(out))

    with zipfile.ZipFile(out, "r") as zf:
        footer_xml = zf.read("word/footer1.xml").decode("utf-8")
    assert "PAGE" in footer_xml
    assert "NUMPAGES" not in footer_xml
    assert "IGNORADO" not in footer_xml


# ---------------------------------------------------------------------------
# 5. Formato inline: *cursiva*, **negrita**, `codigo` y anidamientos
# ---------------------------------------------------------------------------

def test_inline_markdown_runs_nested() -> None:
    builder = docx_builder.DocxBuilder()
    p = builder.doc.add_paragraph()
    docx_builder._append_rich_runs(
        p,
        "Texto *cursiva*, **negrita con *ambas* y `code`**, *otra **fuerte***, "
        "**par *cierre***, ***todo***, *con `a*b`* y 2 * 3 * 4.",
    )
    runs = [(r.text, bool(r.bold), bool(r.italic), r.font.name) for r in p.runs]
    assert ("cursiva", False, True, docx_builder.FONT_MAIN) in runs
    assert ("ambas", True, True, docx_builder.FONT_MAIN) in runs
    assert ("code", False, False, docx_builder.FONT_CODE) in runs
    assert ("fuerte", True, True, docx_builder.FONT_MAIN) in runs
    assert ("cierre", True, True, docx_builder.FONT_MAIN) in runs
    assert ("todo", True, True, docx_builder.FONT_MAIN) in runs
    assert ("a*b", False, False, docx_builder.FONT_CODE) in runs
    assert any("2 * 3 * 4." in txt for txt, b, it, _ in runs if not b and not it)


# ---------------------------------------------------------------------------
# 6. Caption en add_table(..., increment_counter=False) sin duplicar Tabla N:
# ---------------------------------------------------------------------------

def test_add_table_no_duplicate_caption() -> None:
    builder = docx_builder.DocxBuilder()
    builder.add_table(["A", "B"], [["1", "2"]], caption="Primera tabla")
    builder.add_table(
        ["A", "B"],
        [["3", "4"]],
        caption="Tabla sin numerar",
        increment_counter=False,
    )
    builder.add_table(["A", "B"], [["5", "6"]], caption="Segunda tabla")

    captions = [p.text for p in builder.doc.paragraphs if "tabla" in p.text.lower()]
    assert captions == [
        "Tabla 1: Primera tabla",
        "Tabla sin numerar",
        "Tabla 2: Segunda tabla",
    ]


# ---------------------------------------------------------------------------
# 7. Seguridad XML anti Zip-Bomb / DTD / ENTITY
# ---------------------------------------------------------------------------

def test_parse_xml_safe_blocks_dtd_and_oversized() -> None:
    dtd_utf8 = b'<!DOCTYPE foo [<!ENTITY xxe "boom">]><root>&xxe;</root>'
    with pytest.raises(ValueError):
        qa_verify._parse_xml_safe(dtd_utf8, "word/document.xml")

    dtd_utf16 = '<!doctype foo><root/>'.encode("utf-16")
    with pytest.raises(ValueError):
        qa_verify._parse_xml_safe(dtd_utf16, "word/document.xml")

    big_xml = b"<root>" + (b"a" * (qa_verify.MAX_XML_BYTES + 1)) + b"</root>"
    with pytest.raises(ValueError):
        qa_verify._parse_xml_safe(big_xml, "word/document.xml")

    # Simular miembro ZIP cuyo tamano real excede max_bytes
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", b"<root>" + b"x" * 1024 + b"</root>")
    buf.seek(0)
    with zipfile.ZipFile(buf, "r") as zf:
        info = zf.getinfo("word/document.xml")
        with pytest.raises(ValueError):
            qa_verify._read_zip_member_safe(zf, info, max_bytes=100)


# ---------------------------------------------------------------------------
# 8. Auditoria ampliada: comments.xml, core.xml, tblHeader, callouts y 130 palabras
# ---------------------------------------------------------------------------

def test_audit_docx_extended_checks(tmp_path: Path) -> None:
    assert qa_verify.MAX_BODY_PARAGRAPH_WORDS == 130

    builder = docx_builder.DocxBuilder()
    builder.add_cover_page(
        title="Informe",
        subtitle="Subtitulo",
        category="Prueba",
        metadata=[("Autor", "Equipo"), ("Fecha", "2026-12-21")],
    )
    builder.add_document_control(
        tech_sheet=[("Codigo", "DOC-1"), ("Estado", "Borrador")],
        version_history=[["1.0", "2026-12-21", "Equipo", "Inicial"]],
    )
    # Tabla de datos valida (con tblHeader)
    builder.add_table(["Metrica", "Valor"], [["Latencia", "120 ms"]], caption="SLO")
    # Bloque de codigo largo (>130 palabras) -> NO debe generar falso aviso de callout
    long_code = " ".join(f"tok_{i}=1;" for i in range(145))
    builder.add_code_block(long_code, title="Config")
    # Callout largo (>130 palabras) -> SI debe generar aviso
    long_callout = " ".join(["palabra"] * 131)
    builder.add_callout(long_callout, variant="nota")

    # Anadir una tabla de datos sin tblHeader manualmente
    raw_tbl = builder.doc.add_table(rows=2, cols=2)
    for c in raw_tbl.rows[0].cells:
        docx_builder._set_cell_shading(c, "1B365D")
        c.paragraphs[0].text = "Cab"
    for r in raw_tbl.rows:
        docx_builder._set_row_cant_split(r)

    # Anadir metadato en core.xml con raya larga prohibida
    builder.doc.core_properties.title = "Titulo con \u2014 raya"

    out = tmp_path / "audit.docx"
    builder.save(str(out))

    # Inyectar word/comments.xml con emoji prohibido
    patched = tmp_path / "audit_comments.docx"
    comments_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:comment w:id="0"><w:p><w:r><w:t>Revision \U0001F680</w:t></w:r></w:p></w:comment>'
        "</w:comments>"
    ).encode("utf-8")
    with zipfile.ZipFile(out, "r") as zin, zipfile.ZipFile(patched, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr("word/comments.xml", comments_xml)

    report = qa_verify.audit_docx(str(patched))
    assert any("docProps/core.xml" in e and "U+2014" in e for e in report["errors"])
    assert any("word/comments.xml" in e and "emojis" in e for e in report["errors"])
    assert any("tblHeader" in w for w in report["warnings"])
    # No debe dar falsos positivos de tblHeader en portada ni ficha tecnica
    assert sum("tblHeader" in w for w in report["warnings"]) == 1
    # Solo el callout largo debe disparar aviso (no el bloque de codigo)
    callout_warns = [w for w in report["warnings"] if "Callout" in w and "largo" in w]
    assert len(callout_warns) == 1


# ---------------------------------------------------------------------------
# 9. Limpieza de temporales, proteccion de --pdf-out y LibreOffice aislado
# ---------------------------------------------------------------------------

def test_qa_main_cleans_temps_and_preserves_pdf_out(tmp_path: Path, monkeypatch) -> None:
    builder = docx_builder.DocxBuilder()
    builder.add_heading("Introduccion", level=1)
    builder.add_paragraph("Contenido breve y justificado para validar flujo de temporales.")
    docx_path = tmp_path / "doc.docx"
    builder.save(str(docx_path))

    created_targets = []

    def fake_convert(_docx: str, pdf_out: str):
        created_targets.append(Path(pdf_out))
        Path(pdf_out).write_bytes(b"%PDF-1.4 fake")
        return (True, f"OK: {pdf_out}")

    monkeypatch.setattr(qa_verify, "convert_docx_to_pdf", fake_convert)
    monkeypatch.setattr(
        qa_verify,
        "extract_heading_pages_from_pdf",
        lambda _d, _p: ({"1. Introduccion": 2}, 2, []),
    )

    # Caso A: --update-toc sin --render-preview ni --pdf-out -> borra temporal
    monkeypatch.setattr(sys, "argv", ["qa_verify.py", str(docx_path), "--update-toc"])
    assert qa_verify.main() == 0
    assert created_targets and not created_targets[-1].exists()
    assert not docx_path.with_suffix(".preview.pdf").exists()

    # Caso B: --update-toc --pdf-out explicito -> conserva el PDF
    explicit_pdf = tmp_path / "salida_explicita.pdf"
    monkeypatch.setattr(
        sys, "argv", ["qa_verify.py", str(docx_path), "--update-toc", "--pdf-out", str(explicit_pdf)]
    )
    assert qa_verify.main() == 0
    assert explicit_pdf.is_file()

    # Caso C: --pdf-out solo (sin --update-toc ni --render-preview) -> genera y conserva el PDF
    standalone_pdf = tmp_path / "solo_pdf.pdf"
    monkeypatch.setattr(sys, "argv", ["qa_verify.py", str(docx_path), "--pdf-out", str(standalone_pdf)])
    assert qa_verify.main() == 0
    assert standalone_pdf.is_file()

    # Caso D: --render-preview -> conserva .preview.pdf
    monkeypatch.setattr(sys, "argv", ["qa_verify.py", str(docx_path), "--render-preview"])
    assert qa_verify.main() == 0
    assert docx_path.with_suffix(".preview.pdf").is_file()


def test_soffice_conversion_does_not_clobber_existing_pdf(tmp_path: Path, monkeypatch) -> None:
    docx_path = tmp_path / "informe.docx"
    docx_path.write_bytes(b"fake docx")
    existing_pdf = tmp_path / "informe.pdf"
    existing_pdf.write_bytes(b"ORIGINAL_PDF_CONTENT")
    target_pdf = tmp_path / "preview.pdf"

    monkeypatch.setattr(qa_verify, "_find_converter", lambda: ("soffice", "soffice"))

    def fake_run(cmd, capture_output, text, timeout):
        outdir = Path(cmd[cmd.index("--outdir") + 1])
        assert outdir.resolve() != tmp_path.resolve()
        (outdir / "informe.pdf").write_bytes(b"CONVERTED_PDF_CONTENT")
        return mock.Mock(returncode=0, stderr="", stdout="")

    monkeypatch.setattr(qa_verify.subprocess, "run", fake_run)

    ok, _msg = qa_verify.convert_docx_to_pdf(str(docx_path), str(target_pdf))
    assert ok is True
    assert existing_pdf.read_bytes() == b"ORIGINAL_PDF_CONTENT"
    assert target_pdf.read_bytes() == b"CONVERTED_PDF_CONTENT"

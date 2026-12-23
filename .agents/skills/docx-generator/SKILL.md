---
name: docx-generator
description: >-
  Creates formal, visual, clear, complete, and detailed Microsoft Word (.docx)
  documents (technical reports, project specifications, commercial proposals,
  academic papers, and operational manuals). Use this skill whenever the user
  asks to author, generate, lay out, or export a Word (.docx) document with an
  executive cover page, automatic table of contents, structured tables,
  callouts, charts, or diagrams.
---

# Professional Word Document Generator (`docx-generator`)

This skill defines the complete standard for authoring, laying out, illustrating, and validating production-ready `.docx` deliverables.

## Mandatory Workflow

### Step 1: Assess Available Information

- **If the user provides minimal details** (only a broad topic without scope, audience, or focus): propose a numbered outline (levels 1 and 2) first and confirm author, organization/audience, and focus before generating the file.
- **If the user already provides sufficient or detailed information**: generate the full document directly without unnecessary pauses.

### Step 2: Consult Reference Guides

Before building the document, strictly follow the specifications in:

1. [Visual Design System](./references/design-system.md): corporate-tech color palette, universal typography (`Calibri`), A4 margins, minimalist executive cover page, headers/footers, solid-grid tables, callouts, and charts.
2. [Editorial and Layout Guidelines](./references/editorial-guidelines.md): formal tone (Spanish by default unless requested otherwise), strict ban on `U+2014`/`U+2013` and emojis, paragraph density limits, real technical depth, and zero AI clichés.

### Step 3: Plan Document Structure

Include the structural blocks appropriate to the document type and length:

1. **Minimalist executive cover page** (Page 1, no header or page number).
2. **Technical sheet and version control** (Page 2 for formal or long documents; compact/integrated if brief).
3. **Automatic table of contents** (Page 3, native Word TOC field levels 1-3 with real precalculated page numbers, updatable in Word).
4. **Executive summary or general introduction** (clear objectives and main takeaways).
5. **Hierarchically numbered body** (`1.`, `1.1.`, `1.1.1.`) with a page break before every Heading 1.
6. **Formal closing** as applicable: conclusions and next steps, glossary, references/bibliography, and appendices.

### Step 4: Generate Charts and Diagrams (When They Add Clarity)

Use [chart_utils.py](./scripts/chart_utils.py) to create high-resolution (300 DPI) data charts and architecture/flow diagrams aligned with the document palette. Insert every chart as a centered figure with a mandatory numbered caption (`Figura N: ...` in Spanish or `Figure N: ...` if English).

### Step 5: Build the `.docx` with the Standardized Engine

Use [docx_builder.py](./scripts/docx_builder.py) inside a dedicated Python script for the requested document (see [generate_sample_report.py](./examples/generate_sample_report.py) as a reference template).

The engine automatically enforces:
- A4 page with `2.5 cm` margins and universal `Calibri` font.
- **Justified** body text, lists, and callout content, `1.15` line spacing, and `6 pt` after paragraphs.
- Tables with a full solid grid (outer border `#1B365D`, inner lines `#334155`), `#1B365D` header fill, left-aligned text and right-aligned numbers, non-splitting rows (`cantSplit`), and repeated headers across pages (`tblHeader`).
- Orphan-heading protection (`keep_with_next`), widow/orphan control, and preventive substitution of `U+2014`/`U+2013` with `-`.
- Inline header (no table) and clean footer displaying only `Pagina X` (both hidden on the cover page).

### Step 6: Update TOC and Run Automated & Visual QA

Run [qa_verify.py](./scripts/qa_verify.py) on the generated file:

```bash
python scripts/qa_verify.py path/to/document.docx --update-toc
```

(Add `--render-preview` or `--pdf-out path.pdf` only when you want to keep a preview PDF; temporary files from `--update-toc` are created in an isolated temp directory and removed automatically on completion, without ever deleting an explicitly requested PDF.)

The script performs:
1. **Text, formatting, and XML security audit**: safe XML parsing with a `25 MiB` per-member limit, blocking `<!DOCTYPE` / `<!ENTITY`, `defusedxml` support (with safe fallback); scans body, headers, footers, notes, `comments.xml`, and `docProps/core.xml` verifying zero em-dashes (`U+2014`), zero en-dashes (`U+2013`), zero emojis, zero AI clichés, and no overly long paragraphs (`> 130` words, including callouts); checks justification, `keep_with_next`, numbered captions, `cantSplit`, and `tblHeader` in data tables.
2. **PDF conversion (when an engine is available: ONLYOFFICE `x2t` or LibreOffice)** in an isolated temporary directory (never overwriting existing PDFs in the output folder) and real page-number extraction to refresh TOC entries on a second pass.
3. **Optional visual page rendering** (`--render-preview` or `--pdf-out`) to visually inspect page breaks, margins, overlaps, tables, charts, and aesthetic balance.

If any visual or structural defect is detected (nearly empty page, clipped chart, overflowing table, awkward page break, or QA warning), fix the generator script and re-run until QA passes with zero errors.

## Non-Negotiable Rules (Quick Summary)

- **Never use `U+2014` or `U+2013`**: always use a standard hyphen `-` (or parentheses/commas where appropriate).
- **Never use emojis** anywhere in the document.
- **Body text, lists, and callouts are always justified**; in tables, align text left and numbers right.
- **Mandatory numbered captions**: `Tabla N: ...` above every table; `Figura N: ...` below every chart or diagram.
- **Zero filler**: every section must explain the what, why, and how with real technical depth.

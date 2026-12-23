# Visual Design System (`docx-generator`)

This reference defines the exact visual and technical constants enforced across all Microsoft Word documents generated with this skill.

## 1. Color Palette (Modern Corporate + Clean Tech)

Combines executive navy and steel blue with crisp slate and muted teal/cyan accents.

| Visual Role | Name | Hex | RGB | Primary Usage |
| :--- | :--- | :--- | :--- | :--- |
| Primary Dark | Slate Navy | `#1B365D` | `27, 54, 93` | Cover title, Heading 1, table headers, `Tabla N` / `Figura N` labels |
| Primary Mid | Indigo Steel | `#2B5B84` | `43, 91, 132` | Heading 2, primary chart series, `NOTA` callout border |
| Tech Accent | Slate Teal | `#0E7490` | `14, 116, 144` | Cover accent rule, cover category, Heading 3, secondary chart series |
| Light Accent | Soft Cyan | `#0891B2` | `8, 145, 178` | Selective highlights in diagrams and indicators |
| Body Text | Charcoal Gray | `#1F2937` | `31, 41, 55` | Body prose, lists, table cells (cleaner and more legible than pure black) |
| Secondary Text | Slate Gray | `#4B5563` | `75, 85, 99` | Subtitles, figure/table caption descriptions |
| Muted Text | Neutral Gray | `#64748B` | `100, 116, 139` | Headers, footers, metadata labels |
| Zebra Fill | Slate Ice | `#F4F7FA` | `244, 247, 250` | Even table rows |
| Table Borders | Dark Slate / Navy | `#334155` / `#1B365D` | Full solid grid (inner `#334155`, outer frame `#1B365D`), no invisible or dashed borders |
| Subtle Borders | Border Gray | `#CBD5E1` | `203, 213, 225` | Header/footer and cover dividers |
| Code Fill | Paper Gray | `#F8FAFC` | `248, 250, 252` | Code blocks and technical commands |

### Semantic Callout Variants (Zero Emojis)

| Type | Label | Left Border (`3.5 pt`) | Background | Label Color |
| :--- | :--- | :--- | :--- | :--- |
| `nota` | `NOTA` | `#2B5B84` | `#F0F6FC` | `#1B365D` |
| `clave` | `RESUMEN CLAVE` | `#0E7490` | `#F0FDFA` | `#0E7490` |
| `importante` | `IMPORTANTE` | `#B45309` | `#FFFBEB` | `#92400E` |
| `advertencia` | `ADVERTENCIA` | `#B91C1C` | `#FEF2F2` | `#991B1B` |

## 2. Universal Typography

**Calibri** is locked as the primary typeface for its balance of formality, sharpness, and cross-platform compatibility (Windows, macOS Office, Word Web, Google Docs, ONLYOFFICE, and metric-compatible Carlito on LibreOffice/Linux). Technical code and command blocks use **Consolas**.

| Element | Font | Size | Weight / Style | Color | Alignment | Spacing |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Cover category | Calibri | 9.5 pt | Bold, uppercase | `#0E7490` | Left | 0 pt before / 10 pt after |
| Cover title | Calibri | 26 pt | Bold | `#1B365D` | Left | 1.15 line spacing, 8 pt after |
| Cover subtitle | Calibri | 13 pt | Regular | `#4B5563` | Left | 1.25 line spacing, 18 pt after |
| Heading 1 (`1.`) | Calibri | 16 pt | Bold | `#1B365D` | Left | Page break before, subtle `#0E7490` bottom border, 8 pt after |
| Heading 2 (`1.1.`) | Calibri | 13 pt | Bold | `#2B5B84` | Left | 12 pt before / 5 pt after |
| Heading 3 (`1.1.1.`) | Calibri | 11 pt | Bold | `#0E7490` | Left | 9 pt before / 4 pt after |
| Body text | Calibri | 10.5 pt | Regular | `#1F2937` | **Justified** | 1.15 line spacing, 6 pt after |
| Lists (bullet / num.) | Calibri | 10.5 pt | Regular (bold lead-in term) | `#1F2937` | **Justified** | 1.15 line spacing, 3 pt between items / 6 pt at end |
| Callout body | Calibri | 10 pt | Regular | `#1F2937` | **Justified** | 1.15 line spacing, 3 pt after |
| Table header | Calibri | 9.5 pt | Bold | `#FFFFFF` | Per column | `#1B365D` fill |
| Table cells | Calibri | 9.5 pt | Regular | `#1F2937` | Left (text) / Right (numbers) | 1.1 line spacing, padding 5 pt V / 7 pt H |
| Table / figure caption | Calibri | 9 pt | Bold `#1B365D` label + italic `#4B5563` text | Mixed | Left (table) / Centered (figure) | 4 pt before/after |
| Code / commands | Consolas | 9 pt | Regular | `#1E293B` | Left | 1.1 line spacing, `#F8FAFC` fill, `#0E7490` left border |
| Header | Calibri | 8.5 pt | Regular | `#64748B` | Inline paragraph (no table, left + right tab) | Thin `#CBD5E1` bottom rule |
| Footer | Calibri | 8.5 pt | Regular / bold number | `#4B5563` | Inline right-aligned (`Pagina X`) | Thin `#CBD5E1` top rule |

## 3. Page Setup and Breaks

- **Format**: A4 (`21.0 cm x 29.7 cm`).
- **Margins**: `2.5 cm` on all four sides (usable content width: `16.0 cm`).
- **Cover page**: Dedicated Page 1 (`different_first_page_header_footer = True`), no header or page number.
- **Mandatory page breaks**:
  1. After the cover page.
  2. After the technical sheet / version control block (when occupying a dedicated page).
  3. After the table of contents.
  4. Before every level-1 section (`Heading 1`).
- **Pagination hygiene**:
  - `keep_with_next = True` on all headings, table captions, and paragraphs holding figure images.
  - `widow_control = True` on all body paragraphs.
  - `cantSplit` on all table rows and callout boxes.
  - `tblHeader` on the header row of every data table.

## 4. Minimalist Executive Cover Page Structure

1. Clean top whitespace (~`3.5 cm`) or a discreet logo if provided.
2. Uppercase document-type tag (`#0E7490`, 9.5 pt bold).
3. Thin horizontal accent rule (`#0E7490`, 2 pt).
4. Large main title (`#1B365D`, 26 pt bold) and descriptive subtitle (`#4B5563`, 13 pt).
5. Generous executive whitespace to keep the composition clean and formal.
6. Bottom metadata block formatted as a full solid-grid table (Author, Organization / Project, Date, Version, Status / Code), consistent with all other tables in the document.

## 5. Charts and Diagrams Standard

- Always export as **300 DPI PNG** with a clean white background (`#FFFFFF`) and tight bounding margins (`bbox_inches="tight"`).
- Use exclusively the official palette colors (avoid default saturated Matplotlib colors).
- Remove unnecessary top and right borders (`spines['top']`, `spines['right']`), add a subtle grid (`#E2E8F0`), and include direct value labels whenever they improve readability.
- Insert centered at a width between `14.0 cm` and `15.5 cm` to preserve typographic consistency with document prose.

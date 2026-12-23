# Editorial and Layout Guidelines (`docx-generator`)

These rules are mandatory to guarantee formal, rigorous, scannable, and visually clean documents.

## 1. Strict Typographic and Punctuation Rules

1. **Absolute ban on em-dash (`U+2014`) and en-dash (`U+2013`)**:
   - Never use `U+2014` or `U+2013` anywhere in the document (body, headings, tables, notes, captions, or charts).
   - Always use a standard hyphen `-` with spaces (` - `) when a parenthetical break is needed, or preferably commas `, ... ,` and parentheses `( ... )` for cleaner formal punctuation.
   - For numeric or date ranges use a standard hyphen without spaces (`2025-2026`, `10-15%`) or prepositions (`from 2025 to 2026` / `de 2025 a 2026`).
2. **Absolute ban on emojis and informal icons**:
   - Never insert emojis or informal decorative symbols anywhere.
   - To highlight warnings, notes, or takeaways, use styled callout boxes (`add_callout`) with formal labels (`NOTA`, `IMPORTANTE`, `ADVERTENCIA`, `RESUMEN CLAVE`).
3. **Consistent alignment**:
   - **Body text, bullet/numbered lists, and callout content**: always **justified**.
   - **Tables**: align text **left** (prevents awkward word gaps in narrow columns) and numbers, percentages, or currency values **right**.
   - **Headings and code blocks**: aligned **left**.

## 2. Tone, Clarity, and Depth

1. **Formal and precise register**:
   - Write in clear, direct, professional Spanish by default (unless the user explicitly requests another language).
   - Avoid colloquialisms, sales hyperbole, and empty adjectives.
2. **Zero AI clichés or filler**:
   - Avoid empty boilerplate openings (e.g., *"En el vertiginoso mundo actual..."*, *"En el dinamico panorama tecnologico..."*, *"Cabe destacar que..."*, *"Es fundamental senalar que..."*, *"Sin lugar a dudas..."*, *"Un cambio de paradigma sin precedentes..."*, or their English equivalents).
   - Open every section directly with the thesis, concrete context, or key data point.
3. **Real depth (What, Why, and How)**:
   - Never leave sections as superficial two-line summaries or context-free bullet lists.
   - Spell out decision criteria, technical or business implications, metrics, risks, owners, and concrete steps.

## 3. Visual Rhythm and Density Control

1. **Controlled paragraph length**:
   - Keep paragraphs to **3-6 lines** (roughly 45-95 words; QA flags paragraphs above 130 words).
   - If an explanation needs more room, split it into focused paragraphs or pair it with a structured list, comparison table, or callout.
2. **Structured lists with bold lead-in concepts**:
   - When enumerating factors, requirements, phases, or trade-offs, use **`Key concept:`** followed by a concrete, complete explanation.
   - Avoid uninterrupted lists of more than 7-8 items without grouping or subheadings.
3. **Purposeful visual alternation**:
   - Each Level-1 section should combine crisp narrative with at least one useful visual device (structured table, callout box, bold-lead list, code block where relevant, or chart/diagram when it clarifies the point).
   - Omit decorative elements that add no information; every table, callout, or chart must answer a concrete reader question.

## 4. Cross-Reference Conventions

- Always introduce tables and figures in the preceding prose before displaying them (e.g., *"Como se resume en la Tabla 2..."* or *"La Figura 1 detalla la distribucion de costes por fase..."*).
- Number sequentially starting at 1 across the entire document (`Tabla 1`, `Tabla 2`, ...; `Figura 1`, `Figura 2`, ...).
- Place table captions **above** the table and figure captions **below** the image.

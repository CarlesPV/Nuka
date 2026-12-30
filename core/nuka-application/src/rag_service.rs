//! Deterministic encrypted-RAG pipeline services for Nuka v5.4.0 F1B Step 1.
//!
//! Pure application layer (`#![forbid(unsafe_code)]`, zero I/O, zero network, zero wall clock):
//! - Heading/page/table-aware deterministic chunking with hard `max_tokens` enforcement and overlap.
//! - Reciprocal Rank Fusion (RRF, `k = 60`, `top_n_fused = 16`) with deterministic tie-breaking.
//! - Confidence-gated reranking (`min_rerank_score = 0.25`, single-hit strong vec skip `<= 0.15`).
//! - Safe citation label formatting (`[<title> | p.<page_or_0> | s.<chunk_id>]`).
//! - Context-window budget caps (`Ctx4096`: 4/1024; `Ctx8192`: 8/2048) and monotonic taint.

use std::collections::{BTreeMap, BTreeSet};

use nuka_domain::barrier1::sanitize_untrusted_text;
use nuka_domain::{DataClassification, DomainError, TaintState};
use nuka_ports::RerankProvider;
use serde::{Deserialize, Serialize};

use crate::context_budget::{ContextWindowProfile, HeuristicTokenCounter, TokenCounter};

static DEFAULT_TOKEN_COUNTER: HeuristicTokenCounter = HeuristicTokenCounter;

const MAX_CITATION_TITLE_CHARS: usize = 80;

/// Deterministic chunking configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkingConfig {
    pub target_min_tokens: u32,
    pub max_tokens: u32,
    pub overlap_pct: u8,
}

impl Default for ChunkingConfig {
    fn default() -> Self {
        Self {
            target_min_tokens: 192,
            max_tokens: 256,
            overlap_pct: 15,
        }
    }
}

/// Output chunk draft produced by [`chunk_document_deterministic`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentChunkDraft {
    pub chunk_index: i64,
    pub page_number: Option<i64>,
    pub section_path: Option<String>,
    pub char_start: usize,
    pub char_end: usize,
    pub content: String,
    pub token_count: u32,
}

/// Reciprocal Rank Fusion (RRF) configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RrfConfig {
    pub k: u32,
    pub top_n_fused: usize,
}

impl Default for RrfConfig {
    fn default() -> Self {
        Self {
            k: 60,
            top_n_fused: 16,
        }
    }
}

/// Confidence gating configuration controlling reranker invocation and score threshold.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ConfidenceGatingConfig {
    pub min_rerank_score: f32,
    pub skip_rerank_single_max_vec_distance: Option<f64>,
}

impl Default for ConfidenceGatingConfig {
    fn default() -> Self {
        Self {
            min_rerank_score: 0.25,
            skip_rerank_single_max_vec_distance: Some(0.15),
        }
    }
}

/// Decrypted RAG candidate chunk supplied to [`RagRetrievalPipeline::select_chunks`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RagCandidate {
    pub chunk_id: String,
    pub document_id: String,
    pub document_title: String,
    pub namespace: String,
    pub data_classification: DataClassification,
    pub is_tainted: bool,
    pub chunk_index: i64,
    pub page_number: Option<i64>,
    pub section_path: Option<String>,
    pub content: String,
}

/// Final selected RAG chunk ready for Barrier 1 nonce-wrapped prompt injection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetrievedRagChunk {
    pub chunk_id: String,
    pub document_id: String,
    pub document_title: String,
    pub namespace: String,
    pub data_classification: DataClassification,
    pub is_tainted: bool,
    pub page_number: Option<i64>,
    pub section_path: Option<String>,
    pub content: String,
    pub score_bps: u16,
    pub citation_label: String,
}

/// Result returned by [`RagRetrievalPipeline::select_chunks`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RagRetrievalResult {
    pub chunks: Vec<RetrievedRagChunk>,
    pub total_tokens: u32,
    pub reranker_invoked: bool,
    pub effective_taint: TaintState,
}

#[derive(Debug, Clone)]
struct SourceLine<'a> {
    text: &'a str,
    char_start: usize,
    char_end: usize,
}

fn split_lines_with_char_spans(text: &str) -> Vec<SourceLine<'_>> {
    let mut lines = Vec::new();
    let mut byte_idx = 0usize;
    let mut char_idx = 0usize;
    let bytes = text.as_bytes();

    while byte_idx < bytes.len() {
        let line_byte_start = byte_idx;
        let line_char_start = char_idx;
        while byte_idx < bytes.len() && bytes[byte_idx] != b'\n' {
            byte_idx += 1;
        }
        let raw_line = &text[line_byte_start..byte_idx];
        let trimmed_line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_chars = trimmed_line.chars().count();
        let line_char_end = line_char_start + line_chars;
        lines.push(SourceLine {
            text: trimmed_line,
            char_start: line_char_start,
            char_end: line_char_end,
        });
        char_idx += raw_line.chars().count();
        if byte_idx < bytes.len() && bytes[byte_idx] == b'\n' {
            byte_idx += 1;
            char_idx += 1;
        }
    }
    lines
}

fn parse_page_marker(line: &str) -> Option<i64> {
    let trimmed = line.trim();
    if !trimmed.starts_with("<!--") || !trimmed.ends_with("-->") {
        return None;
    }
    let inner = trimmed.strip_prefix("<!--")?.strip_suffix("-->")?.trim();
    let rest = inner
        .strip_prefix("page:")
        .or_else(|| inner.strip_prefix("PAGE:"))
        .or_else(|| inner.strip_prefix("Page:"))?
        .trim();
    let num: i64 = rest.parse().ok()?;
    if num >= 1 { Some(num) } else { None }
}

fn parse_markdown_heading(line: &str) -> Option<(usize, String)> {
    let trimmed = line.trim_start();
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let title = rest.trim().trim_end_matches('#').trim();
    if title.is_empty() {
        return None;
    }
    Some((hashes, title.to_owned()))
}

fn format_section_path(stack: &[(usize, String)]) -> Option<String> {
    if stack.is_empty() {
        return None;
    }
    let joined = stack
        .iter()
        .map(|(_, t)| t.as_str())
        .collect::<Vec<_>>()
        .join(" > ");
    Some(joined)
}

fn is_table_row(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('|') && t.len() >= 2
}

fn is_table_separator(line: &str) -> bool {
    let t = line.trim();
    if !t.starts_with('|') || !t.contains('-') {
        return false;
    }
    t.chars()
        .all(|c| c == '|' || c == '-' || c == ':' || c == ' ' || c == '\t')
}

struct ChunkPiece {
    text: String,
    char_start: usize,
    char_end: usize,
}

fn split_oversized_text(
    text: &str,
    base_char_start: usize,
    max_tokens: u32,
    counter: &dyn TokenCounter,
) -> Vec<ChunkPiece> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    if counter.count_tokens(text) <= max_tokens {
        return vec![ChunkPiece {
            text: text.to_owned(),
            char_start: base_char_start,
            char_end: base_char_start + text.chars().count(),
        }];
    }

    let mut pieces = Vec::new();
    let mut cur = String::new();
    let mut cur_start = base_char_start;
    let mut cursor_chars = 0usize;

    // Iterate whitespace-delimited words while tracking exact char positions.
    let mut byte_pos = 0usize;
    let len = text.len();
    while byte_pos < len {
        // Skip leading spaces inside the line.
        let ws_start = byte_pos;
        while byte_pos < len {
            let ch = match text[byte_pos..].chars().next() {
                Some(c) => c,
                None => break,
            };
            if ch.is_whitespace() {
                byte_pos += ch.len_utf8();
                cursor_chars += 1;
            } else {
                break;
            }
        }
        let _ = ws_start;
        if byte_pos >= len {
            break;
        }
        let word_byte_start = byte_pos;
        let word_char_start = base_char_start + cursor_chars;
        while byte_pos < len {
            let ch = match text[byte_pos..].chars().next() {
                Some(c) => c,
                None => break,
            };
            if ch.is_whitespace() {
                break;
            }
            byte_pos += ch.len_utf8();
            cursor_chars += 1;
        }
        let word = &text[word_byte_start..byte_pos];
        let word_char_end = base_char_start + cursor_chars;

        let candidate = if cur.is_empty() {
            word.to_owned()
        } else {
            format!("{cur} {word}")
        };
        if counter.count_tokens(&candidate) <= max_tokens {
            if cur.is_empty() {
                cur_start = word_char_start;
            }
            cur = candidate;
            continue;
        }

        if !cur.is_empty() {
            let end = word_char_start;
            pieces.push(ChunkPiece {
                text: cur.clone(),
                char_start: cur_start,
                char_end: end.max(cur_start + 1),
            });
            cur.clear();
        }

        if counter.count_tokens(word) <= max_tokens {
            cur = word.to_owned();
            cur_start = word_char_start;
        } else {
            // Single giant token/word: split by Unicode scalars cleanly.
            let mut sub = String::new();
            let mut sub_start = word_char_start;
            let mut sub_cursor = word_char_start;
            for ch in word.chars() {
                let mut next = sub.clone();
                next.push(ch);
                if counter.count_tokens(&next) <= max_tokens {
                    sub = next;
                    sub_cursor += 1;
                } else if !sub.is_empty() {
                    pieces.push(ChunkPiece {
                        text: sub.clone(),
                        char_start: sub_start,
                        char_end: sub_cursor.max(sub_start + 1),
                    });
                    sub.clear();
                    sub.push(ch);
                    sub_start = sub_cursor;
                    sub_cursor += 1;
                } else {
                    // Even one char exceeds max_tokens (pathological counter); emit as-is.
                    sub.push(ch);
                    sub_cursor += 1;
                    pieces.push(ChunkPiece {
                        text: sub.clone(),
                        char_start: sub_start,
                        char_end: sub_cursor.max(sub_start + 1),
                    });
                    sub.clear();
                    sub_start = sub_cursor;
                }
            }
            if !sub.is_empty() {
                cur = sub;
                cur_start = sub_start;
            } else {
                cur_start = word_char_end;
            }
        }
    }

    if !cur.trim().is_empty() {
        let end = base_char_start + text.chars().count();
        pieces.push(ChunkPiece {
            text: cur,
            char_start: cur_start,
            char_end: end.max(cur_start + 1),
        });
    }
    pieces
}

fn select_overlap_lines(
    buf: &[(String, usize, usize)],
    overlap_budget: u32,
    counter: &dyn TokenCounter,
) -> Vec<(String, usize, usize)> {
    if overlap_budget == 0 || buf.is_empty() {
        return Vec::new();
    }
    let mut picked: Vec<(String, usize, usize)> = Vec::new();
    let mut used = 0u32;
    for item in buf.iter().rev() {
        let t = counter.count_tokens(&item.0);
        if t == 0 {
            continue;
        }
        if used.saturating_add(t) <= overlap_budget {
            picked.push(item.clone());
            used = used.saturating_add(t);
        } else {
            break;
        }
    }
    picked.reverse();

    if picked.is_empty() {
        // Fallback: take trailing words from the last line up to overlap_budget.
        if let Some((last_text, _, last_end)) = buf.last() {
            let words: Vec<&str> = last_text.split_whitespace().collect();
            let mut tail: Vec<&str> = Vec::new();
            for &w in words.iter().rev() {
                let mut cand = vec![w];
                cand.extend(tail.iter().copied());
                let joined = cand.join(" ");
                if counter.count_tokens(&joined) <= overlap_budget {
                    tail = cand;
                } else {
                    break;
                }
            }
            if !tail.is_empty() {
                let joined = tail.join(" ");
                let len_chars = joined.chars().count();
                let start = last_end.saturating_sub(len_chars);
                picked.push((joined, start, (*last_end).max(start + 1)));
            }
        }
    }
    picked
}

fn join_buf_text(buf: &[(String, usize, usize)]) -> String {
    buf.iter()
        .map(|(s, _, _)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn flush_buf(
    buf: &mut Vec<(String, usize, usize)>,
    out: &mut Vec<DocumentChunkDraft>,
    page_number: i64,
    section_path: &Option<String>,
    counter: &dyn TokenCounter,
    overlap_budget: u32,
    apply_overlap: bool,
) {
    if buf.is_empty() {
        return;
    }
    let content = join_buf_text(buf);
    if content.trim().is_empty() {
        buf.clear();
        return;
    }
    let char_start = buf.first().map(|x| x.1).unwrap_or(0);
    let char_end = buf
        .last()
        .map(|x| x.2)
        .unwrap_or(char_start + 1)
        .max(char_start + 1);
    let token_count = counter.count_tokens(&content);
    let chunk_index = out.len() as i64;
    out.push(DocumentChunkDraft {
        chunk_index,
        page_number: Some(page_number),
        section_path: section_path.clone(),
        char_start,
        char_end,
        content,
        token_count,
    });

    if apply_overlap && overlap_budget > 0 {
        *buf = select_overlap_lines(buf, overlap_budget, counter);
    } else {
        buf.clear();
    }
}

/// Deterministically chunks a document while tracking page markers (`\x0c`, `<!-- page: N -->`),
/// hierarchical Markdown headings (`#`..`######`), Markdown tables (intact or repeated header),
/// token overlap within the same section/page, and the hard `cfg.max_tokens` ceiling.
pub fn chunk_document_deterministic(
    text: &str,
    cfg: &ChunkingConfig,
    counter: &dyn TokenCounter,
) -> Result<Vec<DocumentChunkDraft>, DomainError> {
    if text.trim().is_empty() {
        return Err(DomainError::PolicyViolation(
            "cannot chunk empty or whitespace-only document text".to_owned(),
        ));
    }
    if cfg.max_tokens == 0 {
        return Err(DomainError::PolicyViolation(
            "chunk max_tokens must be >= 1".to_owned(),
        ));
    }
    if cfg.overlap_pct >= 100 {
        return Err(DomainError::PolicyViolation(
            "chunk overlap_pct must be < 100".to_owned(),
        ));
    }

    let overlap_budget = cfg.max_tokens.saturating_mul(u32::from(cfg.overlap_pct)) / 100;

    let lines = split_lines_with_char_spans(text);
    let mut out: Vec<DocumentChunkDraft> = Vec::new();
    let mut buf: Vec<(String, usize, usize)> = Vec::new();
    let mut heading_stack: Vec<(usize, String)> = Vec::new();
    let mut current_page: i64 = 1;
    let mut section_path: Option<String> = None;
    let mut section_has_body = false;

    let mut idx = 0usize;
    while idx < lines.len() {
        let line = &lines[idx];

        // 1. Handle form-feed (\x0c) page breaks (may appear mid-line).
        if line.text.contains('\x0c') {
            let mut seg_char_offset = line.char_start;
            let segments: Vec<&str> = line.text.split('\x0c').collect();
            for (s_idx, seg) in segments.iter().enumerate() {
                if !seg.trim().is_empty() {
                    let seg_end = seg_char_offset + seg.chars().count();
                    process_regular_line(
                        seg,
                        seg_char_offset,
                        seg_end,
                        cfg.max_tokens,
                        overlap_budget,
                        counter,
                        &mut buf,
                        &mut out,
                        current_page,
                        &mut section_path,
                        &mut heading_stack,
                        &mut section_has_body,
                    );
                }
                seg_char_offset += seg.chars().count();
                if s_idx + 1 < segments.len() {
                    flush_buf(
                        &mut buf,
                        &mut out,
                        current_page,
                        &section_path,
                        counter,
                        overlap_budget,
                        false,
                    );
                    current_page = current_page.saturating_add(1);
                    section_has_body = false;
                    seg_char_offset += 1;
                }
            }
            idx += 1;
            continue;
        }

        // 2. Explicit HTML page marker `<!-- page: N -->`.
        if let Some(page_num) = parse_page_marker(line.text) {
            flush_buf(
                &mut buf,
                &mut out,
                current_page,
                &section_path,
                counter,
                overlap_budget,
                false,
            );
            current_page = page_num;
            section_has_body = false;
            idx += 1;
            continue;
        }

        // 3. Markdown table block (header + separator + contiguous `|` rows).
        if is_table_row(line.text)
            && idx + 1 < lines.len()
            && is_table_separator(lines[idx + 1].text)
        {
            let header = &lines[idx];
            let sep = &lines[idx + 1];
            let mut tbl_end = idx + 2;
            while tbl_end < lines.len() && is_table_row(lines[tbl_end].text) {
                tbl_end += 1;
            }
            let table_lines = &lines[idx..tbl_end];
            let full_table = table_lines
                .iter()
                .map(|l| l.text)
                .collect::<Vec<_>>()
                .join("\n");
            let tbl_char_start = table_lines.first().map(|l| l.char_start).unwrap_or(0);
            let tbl_char_end = table_lines
                .last()
                .map(|l| l.char_end)
                .unwrap_or(tbl_char_start + 1);

            if counter.count_tokens(&full_table) <= cfg.max_tokens {
                // Keep short table intact.
                let cand = if buf.is_empty() {
                    full_table.clone()
                } else {
                    format!("{}\n{}", join_buf_text(&buf), full_table)
                };
                if !buf.is_empty() && counter.count_tokens(&cand) > cfg.max_tokens {
                    flush_buf(
                        &mut buf,
                        &mut out,
                        current_page,
                        &section_path,
                        counter,
                        overlap_budget,
                        false,
                    );
                }
                buf.push((
                    full_table,
                    tbl_char_start,
                    tbl_char_end.max(tbl_char_start + 1),
                ));
            } else {
                // Split long table by data rows repeating header + separator on every chunk.
                // If `buf` holds only heading(s) (no body yet), keep them attached to the
                // first split chunk so we never emit an orphan heading-only chunk.
                let prefix_heading = if !section_has_body && !buf.is_empty() {
                    let h = join_buf_text(&buf);
                    let h_start = buf.first().map(|x| x.1).unwrap_or(header.char_start);
                    buf.clear();
                    Some((h, h_start))
                } else {
                    flush_buf(
                        &mut buf,
                        &mut out,
                        current_page,
                        &section_path,
                        counter,
                        overlap_budget,
                        false,
                    );
                    None
                };
                let mut pending_prefix = prefix_heading;
                let header_block = format!("{}\n{}", header.text, sep.text);
                let header_tokens = counter.count_tokens(&header_block);
                let mut cur_rows: Vec<(String, usize, usize)> = Vec::new();
                for row in &lines[(idx + 2)..tbl_end] {
                    let mut cand_text = String::new();
                    if let Some((ref h, _)) = pending_prefix {
                        cand_text.push_str(h);
                        cand_text.push('\n');
                    }
                    cand_text.push_str(&header_block);
                    for (r, _, _) in &cur_rows {
                        cand_text.push('\n');
                        cand_text.push_str(r);
                    }
                    cand_text.push('\n');
                    cand_text.push_str(row.text);

                    if counter.count_tokens(&cand_text) <= cfg.max_tokens {
                        cur_rows.push((row.text.to_owned(), row.char_start, row.char_end));
                    } else {
                        if !cur_rows.is_empty() {
                            let prefix_str = pending_prefix.take();
                            let mut chunk_text = String::new();
                            let c_start = if let Some((ref h, h_start)) = prefix_str {
                                chunk_text.push_str(h);
                                chunk_text.push('\n');
                                h_start
                            } else {
                                header.char_start
                            };
                            chunk_text.push_str(&header_block);
                            for (r, _, _) in &cur_rows {
                                chunk_text.push('\n');
                                chunk_text.push_str(r);
                            }
                            let c_end = cur_rows
                                .last()
                                .map(|x| x.2)
                                .unwrap_or(row.char_end)
                                .max(c_start + 1);
                            out.push(DocumentChunkDraft {
                                chunk_index: out.len() as i64,
                                page_number: Some(current_page),
                                section_path: section_path.clone(),
                                char_start: c_start,
                                char_end: c_end,
                                token_count: counter.count_tokens(&chunk_text),
                                content: chunk_text,
                            });
                            cur_rows.clear();
                        } else {
                            // Heading + header + row didn't fit together; drop heading text
                            // (it is still preserved in `section_path` metadata) so every chunk
                            // keeps the table header intact.
                            pending_prefix = None;
                        }

                        let single_row_with_header = format!("{header_block}\n{}", row.text);
                        if counter.count_tokens(&single_row_with_header) <= cfg.max_tokens {
                            cur_rows.push((row.text.to_owned(), row.char_start, row.char_end));
                        } else {
                            // Single row + header exceeds cap: split row cleanly under remaining cap.
                            let rem = cfg.max_tokens.saturating_sub(header_tokens).max(1);
                            let pieces =
                                split_oversized_text(row.text, row.char_start, rem, counter);
                            for p in pieces {
                                let combined = format!("{header_block}\n{}", p.text);
                                let combined_tokens = counter.count_tokens(&combined);
                                let final_text = if combined_tokens <= cfg.max_tokens {
                                    combined
                                } else {
                                    p.text
                                };
                                out.push(DocumentChunkDraft {
                                    chunk_index: out.len() as i64,
                                    page_number: Some(current_page),
                                    section_path: section_path.clone(),
                                    char_start: p.char_start,
                                    char_end: p.char_end.max(p.char_start + 1),
                                    token_count: counter.count_tokens(&final_text),
                                    content: final_text,
                                });
                            }
                        }
                    }
                }
                if !cur_rows.is_empty() {
                    let prefix_str = pending_prefix.take();
                    let mut chunk_text = String::new();
                    let c_start = if let Some((ref h, h_start)) = prefix_str {
                        chunk_text.push_str(h);
                        chunk_text.push('\n');
                        h_start
                    } else {
                        header.char_start
                    };
                    chunk_text.push_str(&header_block);
                    for (r, _, _) in &cur_rows {
                        chunk_text.push('\n');
                        chunk_text.push_str(r);
                    }
                    let c_end = cur_rows
                        .last()
                        .map(|x| x.2)
                        .unwrap_or(sep.char_end)
                        .max(c_start + 1);
                    out.push(DocumentChunkDraft {
                        chunk_index: out.len() as i64,
                        page_number: Some(current_page),
                        section_path: section_path.clone(),
                        char_start: c_start,
                        char_end: c_end,
                        token_count: counter.count_tokens(&chunk_text),
                        content: chunk_text,
                    });
                }
            }
            section_has_body = true;
            idx = tbl_end;
            continue;
        }

        // 4. Regular line (possibly a heading or body text).
        process_regular_line(
            line.text,
            line.char_start,
            line.char_end,
            cfg.max_tokens,
            overlap_budget,
            counter,
            &mut buf,
            &mut out,
            current_page,
            &mut section_path,
            &mut heading_stack,
            &mut section_has_body,
        );
        idx += 1;
    }

    flush_buf(
        &mut buf,
        &mut out,
        current_page,
        &section_path,
        counter,
        overlap_budget,
        false,
    );

    if out.is_empty() {
        return Err(DomainError::PolicyViolation(
            "document yielded zero non-empty chunks".to_owned(),
        ));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn process_regular_line(
    line_text: &str,
    char_start: usize,
    char_end: usize,
    max_tokens: u32,
    overlap_budget: u32,
    counter: &dyn TokenCounter,
    buf: &mut Vec<(String, usize, usize)>,
    out: &mut Vec<DocumentChunkDraft>,
    current_page: i64,
    section_path: &mut Option<String>,
    heading_stack: &mut Vec<(usize, String)>,
    section_has_body: &mut bool,
) {
    if line_text.trim().is_empty() {
        return;
    }

    if let Some((level, title)) = parse_markdown_heading(line_text) {
        if *section_has_body && !buf.is_empty() {
            flush_buf(
                buf,
                out,
                current_page,
                section_path,
                counter,
                overlap_budget,
                false,
            );
            *section_has_body = false;
        }
        while heading_stack
            .last()
            .is_some_and(|(existing_level, _)| *existing_level >= level)
        {
            heading_stack.pop();
        }
        heading_stack.push((level, title));
        *section_path = format_section_path(heading_stack);
        // Attach heading line itself as part of the new section if it fits.
        if counter.count_tokens(line_text) <= max_tokens {
            let cand = if buf.is_empty() {
                line_text.to_owned()
            } else {
                format!("{}\n{}", join_buf_text(buf), line_text)
            };
            if counter.count_tokens(&cand) <= max_tokens {
                buf.push((
                    line_text.to_owned(),
                    char_start,
                    char_end.max(char_start + 1),
                ));
            }
        }
        return;
    }

    let pieces = split_oversized_text(line_text, char_start, max_tokens, counter);
    for piece in pieces {
        let cand = if buf.is_empty() {
            piece.text.clone()
        } else {
            format!("{}\n{}", join_buf_text(buf), piece.text)
        };
        if counter.count_tokens(&cand) <= max_tokens {
            buf.push((
                piece.text,
                piece.char_start,
                piece.char_end.max(piece.char_start + 1),
            ));
        } else {
            // Flush current buffer with overlap inside the same section and page.
            flush_buf(
                buf,
                out,
                current_page,
                section_path,
                counter,
                overlap_budget,
                true,
            );
            let with_overlap = if buf.is_empty() {
                piece.text.clone()
            } else {
                format!("{}\n{}", join_buf_text(buf), piece.text)
            };
            if counter.count_tokens(&with_overlap) > max_tokens {
                // Overlap wouldn't leave room for the new piece: drop overlap for progress.
                buf.clear();
            }
            buf.push((
                piece.text,
                piece.char_start,
                piece.char_end.max(piece.char_start + 1),
            ));
        }
    }
    *section_has_body = true;
}

/// Computes Reciprocal Rank Fusion scores across vector and FTS5 ranked ID lists.
/// Deduplicates duplicate IDs inside each list keeping the earliest (best) 1-based rank,
/// sorts descending by score with deterministic ascending `chunk_id` tie-breaking,
/// and truncates to `cfg.top_n_fused`.
pub fn reciprocal_rank_fusion(
    vec_ids: &[String],
    fts_ids: &[String],
    cfg: &RrfConfig,
) -> Vec<(String, f64)> {
    let mut scores: BTreeMap<String, f64> = BTreeMap::new();
    let k = f64::from(cfg.k);

    let mut seen_vec: BTreeSet<&str> = BTreeSet::new();
    let mut rank_vec = 0usize;
    for id in vec_ids {
        if seen_vec.insert(id.as_str()) {
            rank_vec += 1;
            let contrib = 1.0 / (k + rank_vec as f64);
            *scores.entry(id.clone()).or_insert(0.0) += contrib;
        }
    }

    let mut seen_fts: BTreeSet<&str> = BTreeSet::new();
    let mut rank_fts = 0usize;
    for id in fts_ids {
        if seen_fts.insert(id.as_str()) {
            rank_fts += 1;
            let contrib = 1.0 / (k + rank_fts as f64);
            *scores.entry(id.clone()).or_insert(0.0) += contrib;
        }
    }

    let mut ranked: Vec<(String, f64)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(cfg.top_n_fused);
    ranked
}

/// Formats a sanitized, single-line citation label `[<title> | p.<page_or_0> | s.<chunk_id>]`.
pub fn format_citation_label(doc_title: &str, page_number: Option<i64>, chunk_id: &str) -> String {
    let clean_title = sanitize_citation_component(doc_title, MAX_CITATION_TITLE_CHARS, "doc");
    let clean_chunk = sanitize_citation_component(chunk_id, 64, "0");
    let page = page_number.filter(|&p| p > 0).unwrap_or(0);
    format!("[{clean_title} | p.{page} | s.{clean_chunk}]")
}

fn sanitize_citation_component(raw: &str, max_chars: usize, fallback: &str) -> String {
    let base = sanitize_untrusted_text(raw);
    let mut out = String::new();
    let mut prev_space = false;
    for ch in base.chars() {
        let mapped = match ch {
            '[' | ']' | '|' | '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        };
        if mapped.is_whitespace() {
            if !out.is_empty() && !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
        if out.chars().count() >= max_chars {
            break;
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Pure retrieval orchestrator applying RRF fusion, confidence gating, reranking,
/// context-window token caps, citation formatting, and monotonic taint propagation.
pub struct RagRetrievalPipeline<'a> {
    reranker: &'a dyn RerankProvider,
    profile: ContextWindowProfile,
    token_counter: &'a dyn TokenCounter,
    rrf_cfg: RrfConfig,
    gating_cfg: ConfidenceGatingConfig,
}

impl<'a> RagRetrievalPipeline<'a> {
    pub fn new(reranker: &'a dyn RerankProvider, profile: ContextWindowProfile) -> Self {
        Self {
            reranker,
            profile,
            token_counter: &DEFAULT_TOKEN_COUNTER,
            rrf_cfg: RrfConfig::default(),
            gating_cfg: ConfidenceGatingConfig::default(),
        }
    }

    pub fn with_token_counter(mut self, counter: &'a dyn TokenCounter) -> Self {
        self.token_counter = counter;
        self
    }

    pub fn with_rrf_config(mut self, cfg: RrfConfig) -> Self {
        self.rrf_cfg = cfg;
        self
    }

    pub fn with_gating_config(mut self, cfg: ConfidenceGatingConfig) -> Self {
        self.gating_cfg = cfg;
        self
    }

    /// Selects the highest-value RAG chunks permitted under `self.profile`.
    pub fn select_chunks(
        &self,
        query: &str,
        vec_ids: &[String],
        fts_ids: &[String],
        top_vec_distance: Option<f64>,
        candidates: &BTreeMap<String, RagCandidate>,
    ) -> Result<RagRetrievalResult, DomainError> {
        let fused = reciprocal_rank_fusion(vec_ids, fts_ids, &self.rrf_cfg);
        let ordered_candidates: Vec<&RagCandidate> = fused
            .iter()
            .filter_map(|(id, _)| candidates.get(id))
            .collect();

        if ordered_candidates.is_empty() {
            return Ok(RagRetrievalResult {
                chunks: Vec::new(),
                total_tokens: 0,
                reranker_invoked: false,
                effective_taint: TaintState::Clean,
            });
        }

        let mut reranker_invoked = false;
        let mut scored: Vec<(&RagCandidate, f64)> = Vec::new();

        // Confidence gating: skip reranker if there is exactly 1 candidate with strong vec distance.
        let skip_single = ordered_candidates.len() == 1
            && match (
                self.gating_cfg.skip_rerank_single_max_vec_distance,
                top_vec_distance,
            ) {
                (Some(max_d), Some(d)) => d.is_finite() && d <= max_d,
                _ => false,
            };

        if skip_single {
            let dist = top_vec_distance.unwrap_or(1.0).clamp(0.0, 1.0);
            scored.push((ordered_candidates[0], 1.0 - dist));
        } else {
            reranker_invoked = true;
            let texts: Vec<String> = ordered_candidates
                .iter()
                .map(|c| c.content.clone())
                .collect();
            let raw_scores = self.reranker.score(query, &texts)?;
            if raw_scores.len() != texts.len() {
                return Err(DomainError::PortFailure(format!(
                    "reranker returned {} scores for {} candidates",
                    raw_scores.len(),
                    texts.len()
                )));
            }
            for (cand, score) in ordered_candidates.into_iter().zip(raw_scores) {
                if !score.is_finite() || score < self.gating_cfg.min_rerank_score {
                    continue;
                }
                scored.push((cand, f64::from(score)));
            }
            scored.sort_by(|a, b| {
                b.1.total_cmp(&a.1)
                    .then_with(|| a.0.chunk_id.cmp(&b.0.chunk_id))
            });
        }

        let limits = self.profile.limits();
        let max_chunks = limits.rag_top_k_inject_max as usize;
        let mut selected = Vec::new();
        let mut total_tokens = 0u32;
        let mut any_tainted = false;

        for (cand, score) in scored {
            if selected.len() >= max_chunks {
                break;
            }
            let citation_label =
                format_citation_label(&cand.document_title, cand.page_number, &cand.chunk_id);
            let chunk_tokens = self.token_counter.count_tokens(&cand.content).max(1);
            if chunk_tokens > limits.rag_chunk_max_tokens {
                continue;
            }
            let Some(next_total) = total_tokens.checked_add(chunk_tokens) else {
                continue;
            };
            if next_total > limits.rag_max {
                continue;
            }
            total_tokens = next_total;
            if cand.is_tainted || cand.data_classification >= DataClassification::Confidential {
                any_tainted = true;
            }
            let score_bps = (score.clamp(0.0, 1.0) * 10_000.0).round() as u16;
            selected.push(RetrievedRagChunk {
                chunk_id: cand.chunk_id.clone(),
                document_id: cand.document_id.clone(),
                document_title: cand.document_title.clone(),
                namespace: cand.namespace.clone(),
                data_classification: cand.data_classification,
                is_tainted: cand.is_tainted,
                page_number: cand.page_number,
                section_path: cand.section_path.clone(),
                content: cand.content.clone(),
                score_bps,
                citation_label,
            });
        }

        Ok(RagRetrievalResult {
            chunks: selected,
            total_tokens,
            reranker_invoked,
            effective_taint: if any_tainted {
                TaintState::Tainted
            } else {
                TaintState::Clean
            },
        })
    }
}

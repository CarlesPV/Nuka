//! Hardened WebSocket ticket issuance (`POST /api/v1/ws/ticket`) and duplex chat channel
//! (`GET /api/v1/ws`) for Nuka v5.4.0 F1A Step 2A.
//!
//! Security invariants:
//! - Rejects `?ticket=...` query strings and `Sec-WebSocket-Protocol` headers BEFORE upgrade (401).
//! - Single-use 30 s CSPRNG ticket consumed atomically via the first JSON frame (3 s timeout).
//! - Re-checks `RevocationCache::check_access` on every inbound frame (close 1008 on revocation).
//! - Enforces 64 KiB max binary frame size (close 1009 on overflow).
//! - Uses CSPRNG 128-bit hex `nonce_provider` (`ring::rand::SystemRandom`) for `ChatTurnOrchestrator`.
//! - Strips 100% of `<think>...</think>` blocks and sanitizes Markdown via Barrier 3.
//! - Zero raw SQL, zero direct wall-clock calls, zero `unwrap()`/`expect()`.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, Request, Response, StatusCode};
use nuka_adapters_sqlcipher::chat_store::{
    AppendMessageInput, append_conversation_message, get_conversation, list_conversation_messages,
    list_memories,
};
use nuka_adapters_sqlcipher::rag_store::hybrid_search_encrypted;
use nuka_application::chat_service::{
    ChatHistoryEntry, ChatTurnOrchestrator, ChatTurnRequest, VerifiedMemoryFact,
};
use nuka_application::context_budget::ContextWindowProfile;
use nuka_application::rag_service::RagRetrievalPipeline;
use nuka_application::router::SlotBoundaryKey;
use nuka_domain::{
    DataClassification, DeviceId, DomainError, ScopedUserCtx, SessionId, TaintState, TenantId,
    UserId,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::audit::{
    AuditHttpState, WS_TICKET_TTL_MS, WsTicketRecord, authenticate_request, json_response,
    problem_response, random_nonce_hex_16,
};
use crate::http::auth::RevocationNotice;
use crate::http::rag::{embed_768_array, map_decrypted_to_candidates};

const WS_FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_WS_BINARY_BYTES: usize = 65_536;
const MAX_WS_TEXT_BYTES: usize = 65_536;
const MAX_HISTORY_MESSAGES: usize = 200;
const MAX_HISTORY_PAGES: usize = 50;
const DELTA_CHUNK_CHARS: usize = 256;
const WS_CLOSE_POLICY_VIOLATION: u16 = 1008;
const WS_CLOSE_MESSAGE_TOO_BIG: u16 = 1009;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthFrame {
    v: u32,
    #[serde(rename = "type")]
    msg_type: String,
    ticket: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InboundFrame {
    v: u32,
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default)]
    conversation_id: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    rag_enabled: bool,
    #[serde(default)]
    rag_namespaces: Option<Vec<String>>,
    #[serde(default)]
    rag_include_ephemeral: bool,
}

/// `POST /api/v1/ws/ticket`
pub(crate) async fn handle_issue_ws_ticket(
    State(state): State<Arc<AuditHttpState>>,
    req: Request<Body>,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    let claims = match authenticate_request(&state, req.headers(), &trace_id) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(resp) = state.check_ws_ticket_rate_limit(&claims, &trace_id) {
        return resp;
    }

    match state.issue_ws_ticket(&claims) {
        Ok(ticket) => json_response(
            StatusCode::OK,
            &json!({
                "v": 1,
                "ticket": ticket,
                "ttl_secs": WS_TICKET_TTL_MS / 1000,
            }),
            &trace_id,
        ),
        Err(true) => problem_response(
            StatusCode::TOO_MANY_REQUESTS,
            "ws-ticket-capacity-exceeded",
            "Too Many Requests",
            "WebSocket ticket cache is at capacity; retry later",
            &trace_id,
        ),
        Err(false) => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rng-failure",
            "Internal Server Error",
            "failed to generate WebSocket ticket",
            &trace_id,
        ),
    }
}

fn has_forbidden_ws_credentials(query: Option<&str>, headers: &HeaderMap) -> bool {
    if headers.contains_key("sec-websocket-protocol") {
        return true;
    }
    if let Some(q) = query {
        for pair in q.split('&') {
            let key = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
            if key.eq_ignore_ascii_case("ticket")
                || key.eq_ignore_ascii_case("token")
                || key.eq_ignore_ascii_case("authorization")
            {
                return true;
            }
        }
    }
    false
}

/// `GET /api/v1/ws`
pub(crate) async fn handle_ws_upgrade(
    State(state): State<Arc<AuditHttpState>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response<Body> {
    let trace_id = state.next_trace_id();
    if has_forbidden_ws_credentials(uri.query(), &headers) {
        return problem_response(
            StatusCode::UNAUTHORIZED,
            "ws-credential-location-forbidden",
            "Unauthorized",
            "WebSocket ticket must be sent exclusively in the first JSON frame",
            &trace_id,
        );
    }

    ws.on_upgrade(move |socket| run_ws_session(socket, state))
}

fn verify_ticket_revocation(state: &AuditHttpState, rec: &WsTicketRecord) -> bool {
    let (Ok(t_id), Ok(u_id), Ok(d_id), Ok(s_id)) = (
        TenantId::new(rec.tenant_id.clone()),
        UserId::new(rec.user_id.clone()),
        DeviceId::new(rec.device_id.clone()),
        SessionId::new(rec.session_id.clone()),
    ) else {
        return false;
    };
    state
        .revocation_cache
        .check_access(&t_id, &u_id, &d_id, &s_id, rec.auth_epoch)
        .is_ok()
}

async fn send_json_frame(socket: &mut WebSocket, value: &Value) -> bool {
    let Ok(text) = serde_json::to_string(value) else {
        return false;
    };
    socket.send(Message::Text(text.into())).await.is_ok()
}

async fn send_close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await;
}

fn next_seq(seq: &mut u64) -> u64 {
    let current = *seq;
    *seq = seq.saturating_add(1);
    current
}

fn split_utf8_chunks(text: &str, max_chars: usize) -> Vec<&str> {
    if text.is_empty() {
        return vec![""];
    }
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut count = 0usize;
    for (idx, _) in text.char_indices() {
        if count == max_chars {
            chunks.push(&text[start..idx]);
            start = idx;
            count = 0;
        }
        count += 1;
    }
    if start < text.len() {
        chunks.push(&text[start..]);
    }
    chunks
}

fn revocation_notice_matches(notice: &RevocationNotice, rec: &WsTicketRecord) -> bool {
    match notice {
        RevocationNotice::Device {
            tenant_id,
            device_id,
        } => tenant_id == &rec.tenant_id && device_id == &rec.device_id,
        RevocationNotice::Session {
            tenant_id,
            session_id,
        } => tenant_id == &rec.tenant_id && session_id == &rec.session_id,
        RevocationNotice::User { tenant_id, user_id } => {
            tenant_id == &rec.tenant_id && user_id == &rec.user_id
        }
        RevocationNotice::AuthEpoch {
            tenant_id,
            new_epoch,
        } => tenant_id == &rec.tenant_id && *new_epoch != rec.auth_epoch,
    }
}

async fn run_ws_session(mut socket: WebSocket, state: Arc<AuditHttpState>) {
    // 1. Wait up to 3 seconds for the first JSON auth frame containing a single-use ticket.
    let first_msg = tokio::time::timeout(WS_FIRST_FRAME_TIMEOUT, socket.recv()).await;
    let auth_text = match first_msg {
        Ok(Some(Ok(Message::Text(t)))) if t.len() <= MAX_WS_TEXT_BYTES => t,
        Ok(Some(Ok(Message::Text(_)))) => {
            send_close(
                &mut socket,
                WS_CLOSE_MESSAGE_TOO_BIG,
                "text frame exceeds 64 KiB",
            )
            .await;
            return;
        }
        Ok(Some(Ok(Message::Binary(b)))) if b.len() > MAX_WS_BINARY_BYTES => {
            send_close(
                &mut socket,
                WS_CLOSE_MESSAGE_TOO_BIG,
                "binary frame exceeds 64 KiB",
            )
            .await;
            return;
        }
        _ => {
            send_close(
                &mut socket,
                WS_CLOSE_POLICY_VIOLATION,
                "missing or invalid auth frame",
            )
            .await;
            return;
        }
    };

    let Ok(auth) = serde_json::from_str::<AuthFrame>(&auth_text) else {
        send_close(
            &mut socket,
            WS_CLOSE_POLICY_VIOLATION,
            "malformed auth frame",
        )
        .await;
        return;
    };
    if auth.v != 1 || auth.msg_type != "auth" || auth.ticket.is_empty() {
        send_close(&mut socket, WS_CLOSE_POLICY_VIOLATION, "invalid auth frame").await;
        return;
    }

    let Some(ticket_rec) = state.consume_ws_ticket(&auth.ticket) else {
        send_close(
            &mut socket,
            WS_CLOSE_POLICY_VIOLATION,
            "invalid, expired, or replayed ticket",
        )
        .await;
        return;
    };
    // Subscribe BEFORE checking revocation cache so no notice can slip between check and loop.
    let mut rev_rx = state.subscribe_revocations();
    let mut l3_rx = state.subscribe_l3_events();
    if ticket_rec.tenant_id != state.tenant_id || !verify_ticket_revocation(&state, &ticket_rec) {
        send_close(&mut socket, WS_CLOSE_POLICY_VIOLATION, "access revoked").await;
        return;
    }

    let (Ok(tenant_id), Ok(user_id)) = (
        TenantId::new(ticket_rec.tenant_id.clone()),
        UserId::new(ticket_rec.user_id.clone()),
    ) else {
        send_close(&mut socket, WS_CLOSE_POLICY_VIOLATION, "invalid claims").await;
        return;
    };
    let ctx = ScopedUserCtx::new(tenant_id.clone(), user_id.clone());

    let mut seq: u64 = 1;

    // 2. Main message loop: react immediately to broadcast revocations, L3 events, and frames.
    loop {
        let incoming = tokio::select! {
            biased;
            rev = rev_rx.recv() => {
                match rev {
                    Ok(notice) if revocation_notice_matches(&notice, &ticket_rec) => {
                        send_close(&mut socket, WS_CLOSE_POLICY_VIOLATION, "access revoked").await;
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if !verify_ticket_revocation(&state, &ticket_rec) {
                            send_close(&mut socket, WS_CLOSE_POLICY_VIOLATION, "access revoked").await;
                            break;
                        }
                        continue;
                    }
                    _ => continue,
                }
            }
            l3_evt = l3_rx.recv() => {
                match l3_evt {
                    Ok(notice)
                        if notice.tenant_id == ticket_rec.tenant_id
                            && notice.owner_user_id == ticket_rec.user_id =>
                    {
                        if !verify_ticket_revocation(&state, &ticket_rec) {
                            send_close(&mut socket, WS_CLOSE_POLICY_VIOLATION, "access revoked").await;
                            break;
                        }
                        let s = next_seq(&mut seq);
                        let mut frame = notice.payload;
                        if let Some(obj) = frame.as_object_mut() {
                            obj.entry("v").or_insert_with(|| json!(1));
                            obj.entry("type").or_insert_with(|| json!(notice.event_name));
                            obj.entry("event").or_insert_with(|| json!(notice.event_name));
                            obj.entry("pending_l3_count")
                                .or_insert_with(|| json!(notice.pending_l3_count));
                            obj.insert("seq".to_owned(), json!(s));
                        }
                        if !send_json_frame(&mut socket, &frame).await {
                            break;
                        }
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => continue,
                    _ => continue,
                }
            }
            maybe_msg = socket.recv() => match maybe_msg {
                Some(m) => m,
                None => break,
            },
        };
        let msg = match incoming {
            Ok(m) => m,
            Err(_) => break,
        };

        if !verify_ticket_revocation(&state, &ticket_rec) {
            send_close(&mut socket, WS_CLOSE_POLICY_VIOLATION, "access revoked").await;
            break;
        }

        match msg {
            Message::Binary(bytes) => {
                if bytes.len() > MAX_WS_BINARY_BYTES {
                    send_close(
                        &mut socket,
                        WS_CLOSE_MESSAGE_TOO_BIG,
                        "binary frame exceeds 64 KiB",
                    )
                    .await;
                    break;
                }
            }
            Message::Close(_) => break,
            Message::Ping(payload) => {
                if socket.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Message::Pong(_) => {}
            Message::Text(text) => {
                if text.len() > MAX_WS_TEXT_BYTES {
                    send_close(
                        &mut socket,
                        WS_CLOSE_MESSAGE_TOO_BIG,
                        "text frame exceeds 64 KiB",
                    )
                    .await;
                    break;
                }
                let Ok(frame) = serde_json::from_str::<InboundFrame>(&text) else {
                    let s = next_seq(&mut seq);
                    let _ = send_json_frame(
                        &mut socket,
                        &json!({"v": 1, "type": "error", "detail": "invalid JSON frame", "seq": s}),
                    )
                    .await;
                    continue;
                };
                if frame.v != 1 {
                    let s = next_seq(&mut seq);
                    let _ = send_json_frame(
                        &mut socket,
                        &json!({"v": 1, "type": "error", "detail": "unsupported version", "seq": s}),
                    )
                    .await;
                    continue;
                }

                match frame.msg_type.as_str() {
                    "ping" => {
                        let s = next_seq(&mut seq);
                        if !send_json_frame(&mut socket, &json!({"v": 1, "type": "pong", "seq": s}))
                            .await
                        {
                            break;
                        }
                    }
                    "chat.cancel" => {
                        if let Some(ref conv_id) = frame.conversation_id {
                            let _ = state.cancel_active_turn(
                                &ticket_rec.tenant_id,
                                &ticket_rec.user_id,
                                conv_id,
                            );
                        }
                    }
                    "chat.send" => {
                        if let Err(retry_after_secs) = state.check_ws_turn_rate_limit(&ticket_rec) {
                            let s = next_seq(&mut seq);
                            let _ = send_json_frame(
                                &mut socket,
                                &json!({
                                    "v": 1,
                                    "type": "error",
                                    "code": "rate_limited",
                                    "detail": "chat turn rate limit exceeded",
                                    "retry_after_secs": retry_after_secs,
                                    "seq": s,
                                }),
                            )
                            .await;
                            continue;
                        }
                        let (Some(conv_id), Some(user_text)) = (frame.conversation_id, frame.text)
                        else {
                            let s = next_seq(&mut seq);
                            let _ = send_json_frame(
                                &mut socket,
                                &json!({
                                    "v": 1,
                                    "type": "error",
                                    "detail": "conversation_id and text are required",
                                    "seq": s,
                                }),
                            )
                            .await;
                            continue;
                        };
                        let lang_tag = frame.language.unwrap_or_else(|| "es".to_owned());
                        if !handle_chat_send(
                            &mut socket,
                            &state,
                            &mut rev_rx,
                            &ctx,
                            &ticket_rec,
                            &tenant_id,
                            &user_id,
                            &conv_id,
                            &user_text,
                            &lang_tag,
                            frame.rag_enabled,
                            frame.rag_namespaces,
                            frame.rag_include_ephemeral,
                            &mut seq,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    _ => {
                        let s = next_seq(&mut seq);
                        let _ = send_json_frame(
                            &mut socket,
                            &json!({
                                "v": 1,
                                "type": "error",
                                "detail": "unsupported message type",
                                "seq": s,
                            }),
                        )
                        .await;
                    }
                }
            }
        }
    }
}

fn load_newest_history(
    state: &AuditHttpState,
    ctx: &ScopedUserCtx,
    conv_id: &str,
) -> Vec<ChatHistoryEntry> {
    let mut ring: VecDeque<ChatHistoryEntry> = VecDeque::with_capacity(MAX_HISTORY_MESSAGES);
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_HISTORY_PAGES {
        let Ok(page) = list_conversation_messages(
            &state.pool,
            ctx,
            &state.seed_512,
            conv_id,
            cursor.as_deref(),
            MAX_HISTORY_MESSAGES,
        ) else {
            break;
        };
        for m in page.items {
            if ring.len() == MAX_HISTORY_MESSAGES {
                ring.pop_front();
            }
            ring.push_back(ChatHistoryEntry {
                role: m.role,
                content: m.content,
            });
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    ring.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
async fn handle_chat_send(
    socket: &mut WebSocket,
    state: &Arc<AuditHttpState>,
    rev_rx: &mut tokio::sync::broadcast::Receiver<RevocationNotice>,
    ctx: &ScopedUserCtx,
    ticket_rec: &WsTicketRecord,
    tenant_id: &TenantId,
    user_id: &UserId,
    conv_id: &str,
    user_text: &str,
    lang_tag: &str,
    rag_enabled: bool,
    rag_namespaces: Option<Vec<String>>,
    rag_include_ephemeral: bool,
    seq: &mut u64,
) -> bool {
    let conv = match get_conversation(&state.pool, ctx, &state.seed_512, conv_id) {
        Ok(Some(c)) => c,
        _ => {
            let s = next_seq(seq);
            return send_json_frame(
                socket,
                &json!({
                    "v": 1,
                    "type": "error",
                    "detail": "conversation not found or forbidden",
                    "seq": s,
                }),
            )
            .await;
        }
    };

    let dedup_rag_namespaces = if rag_enabled {
        let raw_ns =
            rag_namespaces.unwrap_or_else(|| vec!["personal".to_owned(), "trabajo".to_owned()]);
        if raw_ns.len() > 2 {
            let s = next_seq(seq);
            return send_json_frame(
                socket,
                &json!({
                    "v": 1,
                    "type": "error",
                    "code": "too_many_namespaces",
                    "detail": "at most 2 vault namespaces are allowed",
                    "seq": s,
                }),
            )
            .await;
        }
        raw_ns
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    let Some(cancel_flag) =
        state.register_active_turn(&ticket_rec.tenant_id, &ticket_rec.user_id, conv_id)
    else {
        let s = next_seq(seq);
        return send_json_frame(
            socket,
            &json!({
                "v": 1,
                "type": "error",
                "detail": "server turn capacity exceeded",
                "seq": s,
            }),
        )
        .await;
    };

    let s_think = next_seq(seq);
    if !send_json_frame(
        socket,
        &json!({
            "v": 1,
            "type": "ASSISTANT_STATE_CHANGED",
            "event": "ASSISTANT_STATE_CHANGED",
            "state": "thinking",
            "conversation_id": conv_id,
            "seq": s_think,
        }),
    )
    .await
    {
        state.remove_active_turn(
            &ticket_rec.tenant_id,
            &ticket_rec.user_id,
            conv_id,
            &cancel_flag,
        );
        return false;
    }

    let history = load_newest_history(state, ctx, conv_id);

    let verified_memories: Vec<VerifiedMemoryFact> =
        list_memories(&state.pool, ctx, &state.seed_512, None, 100)
            .map(|p| {
                p.items
                    .into_iter()
                    .filter(|m| m.confirmed)
                    .map(|m| VerifiedMemoryFact {
                        category: m.category,
                        fact_summary: m.content,
                    })
                    .collect()
            })
            .unwrap_or_default();

    let initial_taint = if conv.is_tainted {
        TaintState::Tainted
    } else {
        TaintState::Clean
    };

    let turn_req = ChatTurnRequest {
        boundary: SlotBoundaryKey {
            tenant_id: tenant_id.clone(),
            owner_user_id: user_id.clone(),
            conversation_id: conv_id.to_owned(),
            taint: initial_taint,
            fork_epoch: 0,
        },
        user_text: user_text.to_owned(),
        detected_language_tag: lang_tag.to_owned(),
        data_classification: conv.data_classification,
        history,
        verified_memories,
        untrusted_context: Vec::new(),
        custom_instructions: None,
        force_thinking: None,
    };

    // Run blocking RAG retrieval + LLM inference on spawn_blocking while polling socket for cancel/close.
    let state_for_task = Arc::clone(state);
    let cancel_for_task = Arc::clone(&cancel_flag);
    let ctx_for_task = ctx.clone();
    let mut handle = tokio::task::spawn_blocking(move || {
        if cancel_for_task.load(Ordering::Acquire) {
            return None;
        }
        let orch = ChatTurnOrchestrator::new(
            state_for_task.clock.as_ref(),
            state_for_task.llm.as_ref(),
            0,
            ContextWindowProfile::Ctx4096,
            || random_nonce_hex_16().unwrap_or_default(),
        );
        if rag_enabled {
            let query_emb =
                match embed_768_array(state_for_task.embedder.as_ref(), &turn_req.user_text) {
                    Ok(e) => e,
                    Err(_) => {
                        return Some(Err(DomainError::PortFailure(
                            "embedding provider unavailable or returned invalid vector".to_owned(),
                        )));
                    }
                };
            let hits = match hybrid_search_encrypted(
                &state_for_task.pool,
                &ctx_for_task,
                &state_for_task.seed_512,
                state_for_task.clock.as_ref(),
                &dedup_rag_namespaces,
                rag_include_ephemeral,
                &turn_req.user_text,
                &query_emb,
                30,
            ) {
                Ok(h) => h,
                Err(err) => {
                    return Some(Err(DomainError::PortFailure(format!(
                        "RAG hybrid search failed: {err}"
                    ))));
                }
            };
            let candidates = map_decrypted_to_candidates(hits.chunks);
            let pipeline = RagRetrievalPipeline::new(
                state_for_task.reranker.as_ref(),
                ContextWindowProfile::Ctx4096,
            );
            let retrieved = match pipeline.select_chunks(
                &turn_req.user_text,
                &hits.vec_ids,
                &hits.fts_ids,
                hits.top_vec_distance,
                &candidates,
            ) {
                Ok(r) => r,
                Err(err) => return Some(Err(err)),
            };
            Some(orch.run_turn_with_rag(&turn_req, &retrieved.chunks))
        } else {
            Some(orch.run_turn(&turn_req))
        }
    });

    let mut socket_closed = false;
    let mut cancelled_in_flight = false;
    let turn_join = loop {
        tokio::select! {
            biased;
            rev = rev_rx.recv() => {
                match rev {
                    Ok(notice) if revocation_notice_matches(&notice, ticket_rec) => {
                        cancel_flag.store(true, Ordering::Release);
                        send_close(socket, WS_CLOSE_POLICY_VIOLATION, "access revoked").await;
                        socket_closed = true;
                        break None;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
                        if !verify_ticket_revocation(state, ticket_rec) =>
                    {
                        cancel_flag.store(true, Ordering::Release);
                        send_close(socket, WS_CLOSE_POLICY_VIOLATION, "access revoked").await;
                        socket_closed = true;
                        break None;
                    }
                    _ => {}
                }
            }
            res = &mut handle => break Some(res),
            incoming = socket.recv() => {
                match incoming {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => {
                        cancel_flag.store(true, Ordering::Release);
                        socket_closed = true;
                        break None;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            cancel_flag.store(true, Ordering::Release);
                            socket_closed = true;
                            break None;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Binary(bytes))) => {
                        if bytes.len() > MAX_WS_BINARY_BYTES {
                            cancel_flag.store(true, Ordering::Release);
                            send_close(
                                socket,
                                WS_CLOSE_MESSAGE_TOO_BIG,
                                "binary frame exceeds 64 KiB",
                            )
                            .await;
                            socket_closed = true;
                            break None;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if text.len() > MAX_WS_TEXT_BYTES {
                            cancel_flag.store(true, Ordering::Release);
                            send_close(
                                socket,
                                WS_CLOSE_MESSAGE_TOO_BIG,
                                "text frame exceeds 64 KiB",
                            )
                            .await;
                            socket_closed = true;
                            break None;
                        }
                        if let Ok(frame) = serde_json::from_str::<InboundFrame>(&text)
                            && frame.v == 1
                        {
                            match frame.msg_type.as_str() {
                                "chat.cancel" => {
                                    let target = frame.conversation_id.as_deref().unwrap_or(conv_id);
                                    if target == conv_id {
                                        cancel_flag.store(true, Ordering::Release);
                                        cancelled_in_flight = true;
                                        break None;
                                    }
                                    let _ = state.cancel_active_turn(
                                        &ticket_rec.tenant_id,
                                        &ticket_rec.user_id,
                                        target,
                                    );
                                }
                                "ping" => {
                                    let s = next_seq(seq);
                                    if !send_json_frame(
                                        socket,
                                        &json!({"v": 1, "type": "pong", "seq": s}),
                                    )
                                    .await
                                    {
                                        cancel_flag.store(true, Ordering::Release);
                                        socket_closed = true;
                                        break None;
                                    }
                                }
                                _ => {
                                    let s = next_seq(seq);
                                    let _ = send_json_frame(
                                        socket,
                                        &json!({
                                            "v": 1,
                                            "type": "error",
                                            "code": "turn_in_progress",
                                            "detail": "a chat turn is already running on this connection",
                                            "seq": s,
                                        }),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    if socket_closed {
        state.remove_active_turn(
            &ticket_rec.tenant_id,
            &ticket_rec.user_id,
            conv_id,
            &cancel_flag,
        );
        return false;
    }

    if cancelled_in_flight || cancel_flag.load(Ordering::Acquire) {
        state.remove_active_turn(
            &ticket_rec.tenant_id,
            &ticket_rec.user_id,
            conv_id,
            &cancel_flag,
        );
        let s_cancel = next_seq(seq);
        let ok_cancel = send_json_frame(
            socket,
            &json!({
                "v": 1,
                "type": "chat.cancelled",
                "conversation_id": conv_id,
                "seq": s_cancel,
            }),
        )
        .await;
        let s_idle = next_seq(seq);
        let ok_idle = send_json_frame(
            socket,
            &json!({
                "v": 1,
                "type": "ASSISTANT_STATE_CHANGED",
                "event": "ASSISTANT_STATE_CHANGED",
                "state": "idle",
                "conversation_id": conv_id,
                "seq": s_idle,
            }),
        )
        .await;
        return ok_cancel && ok_idle;
    }

    // Mid-turn revocation guard: re-verify BEFORE any DB persistence or streamed delta.
    if !verify_ticket_revocation(state, ticket_rec) {
        state.remove_active_turn(
            &ticket_rec.tenant_id,
            &ticket_rec.user_id,
            conv_id,
            &cancel_flag,
        );
        send_close(socket, WS_CLOSE_POLICY_VIOLATION, "access revoked").await;
        return false;
    }

    let turn_res = match turn_join {
        Some(Ok(Some(res))) => res,
        _ => {
            state.remove_active_turn(
                &ticket_rec.tenant_id,
                &ticket_rec.user_id,
                conv_id,
                &cancel_flag,
            );
            let s_err = next_seq(seq);
            let _ = send_json_frame(
                socket,
                &json!({
                    "v": 1,
                    "type": "error",
                    "detail": "chat turn failed",
                    "seq": s_err,
                }),
            )
            .await;
            let s_idle = next_seq(seq);
            return send_json_frame(
                socket,
                &json!({
                    "v": 1,
                    "type": "ASSISTANT_STATE_CHANGED",
                    "event": "ASSISTANT_STATE_CHANGED",
                    "state": "idle",
                    "conversation_id": conv_id,
                    "seq": s_idle,
                }),
            )
            .await;
        }
    };

    let output = match turn_res {
        Ok(out) => out,
        Err(_) => {
            state.remove_active_turn(
                &ticket_rec.tenant_id,
                &ticket_rec.user_id,
                conv_id,
                &cancel_flag,
            );
            let s_err = next_seq(seq);
            let _ = send_json_frame(
                socket,
                &json!({
                    "v": 1,
                    "type": "error",
                    "detail": "chat turn failed",
                    "seq": s_err,
                }),
            )
            .await;
            let s_idle = next_seq(seq);
            return send_json_frame(
                socket,
                &json!({
                    "v": 1,
                    "type": "ASSISTANT_STATE_CHANGED",
                    "event": "ASSISTANT_STATE_CHANGED",
                    "state": "idle",
                    "conversation_id": conv_id,
                    "seq": s_idle,
                }),
            )
            .await;
        }
    };

    let persist_cls = if output.used_terceros_rag {
        DataClassification::Terceros
    } else if output.effective_taint.is_tainted() {
        conv.data_classification
            .max(DataClassification::Confidential)
    } else {
        conv.data_classification
    };

    // Persist sanitized user and assistant turns in encrypted SQLCipher storage.
    // Fail-closed: never emit chat.done if either write fails.
    let user_write = append_conversation_message(
        &state.pool,
        ctx,
        &state.seed_512,
        &AppendMessageInput {
            conversation_id: conv_id.to_owned(),
            role: "user".to_owned(),
            content: user_text.to_owned(),
            data_classification: persist_cls,
            model_used: None,
        },
        state.clock.as_ref(),
    );
    if user_write.is_err() {
        state.remove_active_turn(
            &ticket_rec.tenant_id,
            &ticket_rec.user_id,
            conv_id,
            &cancel_flag,
        );
        let s_err = next_seq(seq);
        let _ = send_json_frame(
            socket,
            &json!({
                "v": 1,
                "type": "error",
                "code": "persistence_failed",
                "detail": "failed to persist user message",
                "seq": s_err,
            }),
        )
        .await;
        let s_idle = next_seq(seq);
        return send_json_frame(
            socket,
            &json!({
                "v": 1,
                "type": "ASSISTANT_STATE_CHANGED",
                "event": "ASSISTANT_STATE_CHANGED",
                "state": "idle",
                "conversation_id": conv_id,
                "seq": s_idle,
            }),
        )
        .await;
    }
    let assistant_write = append_conversation_message(
        &state.pool,
        ctx,
        &state.seed_512,
        &AppendMessageInput {
            conversation_id: conv_id.to_owned(),
            role: "assistant".to_owned(),
            content: output.response_markdown.clone(),
            data_classification: persist_cls,
            model_used: Some(output.model_id.clone()),
        },
        state.clock.as_ref(),
    );
    if assistant_write.is_err() {
        state.remove_active_turn(
            &ticket_rec.tenant_id,
            &ticket_rec.user_id,
            conv_id,
            &cancel_flag,
        );
        let s_err = next_seq(seq);
        let _ = send_json_frame(
            socket,
            &json!({
                "v": 1,
                "type": "error",
                "code": "persistence_failed",
                "detail": "failed to persist assistant message",
                "seq": s_err,
            }),
        )
        .await;
        let s_idle = next_seq(seq);
        return send_json_frame(
            socket,
            &json!({
                "v": 1,
                "type": "ASSISTANT_STATE_CHANGED",
                "event": "ASSISTANT_STATE_CHANGED",
                "state": "idle",
                "conversation_id": conv_id,
                "seq": s_idle,
            }),
        )
        .await;
    }

    state
        .metrics
        .add_llm_tokens(u64::from(output.total_tokens_reserved));

    let s_speak = next_seq(seq);
    if !send_json_frame(
        socket,
        &json!({
            "v": 1,
            "type": "ASSISTANT_STATE_CHANGED",
            "event": "ASSISTANT_STATE_CHANGED",
            "state": "speaking",
            "conversation_id": conv_id,
            "seq": s_speak,
        }),
    )
    .await
    {
        state.remove_active_turn(
            &ticket_rec.tenant_id,
            &ticket_rec.user_id,
            conv_id,
            &cancel_flag,
        );
        return false;
    }

    for chunk in split_utf8_chunks(&output.response_markdown, DELTA_CHUNK_CHARS) {
        if cancel_flag.load(Ordering::Acquire) {
            break;
        }
        if !verify_ticket_revocation(state, ticket_rec) {
            state.remove_active_turn(
                &ticket_rec.tenant_id,
                &ticket_rec.user_id,
                conv_id,
                &cancel_flag,
            );
            send_close(socket, WS_CLOSE_POLICY_VIOLATION, "access revoked").await;
            return false;
        }
        let s_delta = next_seq(seq);
        if !send_json_frame(
            socket,
            &json!({
                "v": 1,
                "type": "chat.delta",
                "conversation_id": conv_id,
                "delta": chunk,
                "seq": s_delta,
            }),
        )
        .await
        {
            state.remove_active_turn(
                &ticket_rec.tenant_id,
                &ticket_rec.user_id,
                conv_id,
                &cancel_flag,
            );
            return false;
        }
    }

    let s_idle = next_seq(seq);
    let ok_idle = send_json_frame(
        socket,
        &json!({
            "v": 1,
            "type": "ASSISTANT_STATE_CHANGED",
            "event": "ASSISTANT_STATE_CHANGED",
            "state": "idle",
            "conversation_id": conv_id,
            "seq": s_idle,
        }),
    )
    .await;

    let s_done = next_seq(seq);
    let ok_done = send_json_frame(
        socket,
        &json!({
            "v": 1,
            "type": "chat.done",
            "conversation_id": conv_id,
            "route": output.route,
            "level": output.level,
            "language": output.language.as_iso639_1(),
            "is_tainted": output.effective_taint.is_tainted(),
            "citations": output.citations_used,
            "seq": s_done,
        }),
    )
    .await;

    state.remove_active_turn(
        &ticket_rec.tenant_id,
        &ticket_rec.user_id,
        conv_id,
        &cancel_flag,
    );
    ok_idle && ok_done
}

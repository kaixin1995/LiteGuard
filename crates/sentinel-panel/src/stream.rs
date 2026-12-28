use super::*;
use uuid::Uuid;

pub(super) async fn stream_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, PanelApiError> {
    let auth = verify_panel_role_async(&state, &headers, PanelRole::Public).await?;
    let role = auth.panel_role();
    let user_id = auth.actor_user_id().map(str::to_string);
    let session_id = match &auth {
        super::auth_v2::AuthContext::Session { session, .. } => Some(session.id.clone()),
        _ => None,
    };
    let can_read_audit = auth.can_read_audit();
    let ticket = Uuid::new_v4().to_string();
    let expires_at = Utc::now().timestamp() + STREAM_TICKET_TTL_SECONDS;
    {
        let mut tickets = state.stream_tickets.lock().map_err(sqlite_lock_error)?;
        tickets.retain(|_, ticket| ticket.expires_at > Utc::now().timestamp());
        tickets.insert(
            ticket.clone(),
            StreamTicket {
                role,
                user_id,
                session_id,
                can_read_audit,
                expires_at,
            },
        );
    }
    Ok(Json(json!({
        "ticket": ticket,
        "role": role,
        "expires_in_seconds": STREAM_TICKET_TTL_SECONDS
    })))
}

#[derive(Debug, Deserialize)]
pub(super) struct StreamQuery {
    ticket: String,
}

pub(super) async fn stream(
    websocket: WebSocketUpgrade,
    State(state): State<AppState>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> Result<Response, PanelApiError> {
    if state.master_key.is_sealed() {
        return Err(PanelApiError::new(StatusCode::LOCKED, "kms_sealed"));
    }
    if headers.get(header::ORIGIN).is_none() {
        return Err(PanelApiError::new(StatusCode::FORBIDDEN, "missing_origin"));
    }
    let secure =
        super::auth_v2::is_https_request(remote_addr.ip(), &headers, &state.trusted_proxies);
    super::auth_v2::verify_origin_header(
        remote_addr.ip(),
        &headers,
        &state.trusted_proxies,
        secure,
    )?;
    let ticket = consume_stream_ticket(&state, &query.ticket)?;
    if let Some(session_id) = ticket.session_id.as_deref() {
        if !state.repo.is_session_active(session_id).await? {
            return Err(PanelApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_stream_ticket",
            ));
        }
    } else if let Some(user_id) = ticket.user_id.as_deref() {
        let active = state
            .repo
            .get_user_by_id(user_id)
            .await?
            .is_some_and(|u| u.disabled_at.is_none());
        if !active {
            return Err(PanelApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_stream_ticket",
            ));
        }
    }
    Ok(websocket.on_upgrade(move |socket| stream_socket(socket, state, ticket)))
}

fn consume_stream_ticket(state: &AppState, ticket: &str) -> Result<StreamTicket, PanelApiError> {
    let mut tickets = state.stream_tickets.lock().map_err(sqlite_lock_error)?;
    let now = Utc::now().timestamp();
    tickets.retain(|_, ticket| ticket.expires_at > now);
    let Some(ticket) = tickets.remove(ticket) else {
        return Err(PanelApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_stream_ticket",
        ));
    };
    Ok(ticket)
}

async fn stream_socket(mut socket: WebSocket, state: AppState, ticket: StreamTicket) {
    let role = ticket.role;
    let mut receiver = state.events.subscribe();
    let mut heartbeat = tokio::time::interval(Duration::from_secs(STREAM_HEARTBEAT_SECONDS));
    if send_stream_event(&mut socket, PanelStreamEvent::hello(role))
        .await
        .is_err()
    {
        return;
    }
    loop {
        tokio::select! {
            event = receiver.recv() => {
                if state.master_key.is_sealed() {
                    break;
                }
                if let Some(session_id) = ticket.session_id.as_deref() {
                    if !state.repo.is_session_active(session_id).await.unwrap_or(false) {
                        break;
                    }
                } else if let Some(user_id) = ticket.user_id.as_deref() {
                    let still_active = state
                        .repo
                        .get_user_by_id(user_id)
                        .await
                        .ok()
                        .flatten()
                        .is_some_and(|u| u.disabled_at.is_none());
                    if !still_active {
                        break;
                    }
                }
                match event {
                    Ok(ev) => {
                        let mut out = PanelStreamEvent::refresh_datasets(role, ev.datasets);
                        if !ticket.can_read_audit {
                            out.datasets.retain(|d| *d != "audit_logs");
                        }
                        if out.datasets.is_empty() {
                            continue;
                        }
                        if send_stream_event(&mut socket, out).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let mut out = PanelStreamEvent::refresh(role);
                        if !ticket.can_read_audit {
                            out.datasets.retain(|d| *d != "audit_logs");
                        }
                        if send_stream_event(&mut socket, out).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = heartbeat.tick() => {
                if state.master_key.is_sealed() {
                    break;
                }
                if let Some(session_id) = ticket.session_id.as_deref() {
                    if !state.repo.is_session_active(session_id).await.unwrap_or(false) {
                        break;
                    }
                }
                if socket.send(Message::Ping(Vec::new())).await.is_err() {
                    break;
                }
            }
            inbound = socket.recv() => {
                match inbound {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}

async fn send_stream_event(
    socket: &mut WebSocket,
    event: PanelStreamEvent,
) -> Result<(), axum::Error> {
    let payload = serde_json::to_string(&event).unwrap_or_else(|_| {
        "{\"type\":\"refresh\",\"role\":\"public\",\"retry_after_seconds\":5}".to_string()
    });
    socket.send(Message::Text(payload)).await
}

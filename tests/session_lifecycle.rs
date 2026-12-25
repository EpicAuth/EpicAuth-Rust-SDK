use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use epicauth::{EpicAuth, EpicAuthError, LicenseOptions};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct MockServerState {
    signing_key: SigningKey,
    expected_session_id: String,
    init_calls: AtomicUsize,
    total_calls: AtomicUsize,
    session_expired: AtomicBool,
    tamper_signature: AtomicBool,
    omit_init_session_id: AtomicBool,
    recorded_sessions: Mutex<Vec<(String, Option<String>)>>,
}

struct MockServer {
    url: String,
    public_key_hex: String,
    state: Arc<MockServerState>,
}

fn parse_form_body(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter_map(|pair| {
            let mut parts = pair.splitn(2, '=');
            let k = parts.next()?;
            let v = parts.next().unwrap_or("");
            if k.is_empty() {
                None
            } else {
                Some((url_decode(k), url_decode(v)))
            }
        })
        .collect()
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn start_mock_server(session_id: &str) -> MockServer {
    let mut rng = rand::rngs::OsRng;
    let signing_key = SigningKey::generate(&mut rng);
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let state = Arc::new(MockServerState {
        signing_key,
        expected_session_id: session_id.to_string(),
        init_calls: AtomicUsize::new(0),
        total_calls: AtomicUsize::new(0),
        session_expired: AtomicBool::new(false),
        tamper_signature: AtomicBool::new(false),
        omit_init_session_id: AtomicBool::new(false),
        recorded_sessions: Mutex::new(Vec::new()),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_state = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&server_state);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end;
                loop {
                    let n = match socket.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }

                let header_str = String::from_utf8_lossy(&buf[..header_end]);
                let content_length: usize = header_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);

                while buf.len() < header_end + content_length {
                    let n = match socket.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                }

                let body_str =
                    String::from_utf8_lossy(&buf[header_end..header_end + content_length]);
                let params = parse_form_body(&body_str);
                let req_type = params.get("type").cloned().unwrap_or_default();
                let req_sid = params.get("sessionid").cloned();

                state.total_calls.fetch_add(1, Ordering::SeqCst);
                state
                    .recorded_sessions
                    .lock()
                    .unwrap()
                    .push((req_type.clone(), req_sid.clone()));

                let response_json = match req_type.as_str() {
                    "init" => {
                        state.init_calls.fetch_add(1, Ordering::SeqCst);
                        // Slight delay to exercise concurrent init locking.
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        if state.omit_init_session_id.load(Ordering::SeqCst) {
                            r#"{"success":true,"message":"Initialized"}"#.to_string()
                        } else {
                            format!(
                                r#"{{"success":true,"message":"Initialized","sessionid":"{}","appinfo":{{"numUsers":"10","numOnlineUsers":"2","numKeys":"20","version":"1.0.0","customerPanelLink":"https://epicauth.cc/panel"}}}}"#,
                                state.expected_session_id
                            )
                        }
                    }
                    _ if state.session_expired.load(Ordering::SeqCst)
                        || req_sid.as_deref() != Some(state.expected_session_id.as_str()) =>
                    {
                        r#"{"success":false,"message":"Session is not validated"}"#.to_string()
                    }
                    "license" => {
                        r#"{"success":true,"message":"Logged in","info":{"username":"alice","subscriptions":[{"subscription":"pro","key":"KEY-1","expiry":"1900000000","timeleft":3600,"level":"2"}],"ip":"127.0.0.1","hwid":"HWID-TEST","createdate":1700000000,"lastlogin":1700001000}}"#.to_string()
                    }
                    "var" => {
                        let varid = params.get("varid").cloned().unwrap_or_default();
                        format!(r#"{{"success":true,"message":"val:{varid}"}}"#)
                    }
                    "setvar" => r#"{"success":true,"message":"Updated"}"#.to_string(),
                    "getvar" => r#"{"success":true,"response":"dark"}"#.to_string(),
                    "fetchStats" => {
                        r#"{"success":true,"message":"Stats","appinfo":{"numUsers":"42","numOnlineUsers":"7","numKeys":"100","version":"1.0.0","customerPanelLink":"https://epicauth.cc/panel"}}"#.to_string()
                    }
                    "changeUsername" => r#"{"success":true,"message":"Changed"}"#.to_string(),
                    "check" => r#"{"success":true,"message":"Session is validated"}"#.to_string(),
                    "logout" => r#"{"success":true,"message":"Logged out"}"#.to_string(),
                    _ => r#"{"success":false,"message":"Unknown request"}"#.to_string(),
                };

                let timestamp = Utc::now().timestamp().to_string();
                let payload = format!("{timestamp}{response_json}");
                let mut sig_bytes = state.signing_key.sign(payload.as_bytes()).to_bytes();
                if state.tamper_signature.load(Ordering::SeqCst) {
                    sig_bytes[0] ^= 0xff;
                }
                let sig_hex = hex::encode(sig_bytes);

                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nx-signature-ed25519: {}\r\nx-signature-timestamp: {}\r\nConnection: close\r\n\r\n{}",
                    response_json.len(),
                    sig_hex,
                    timestamp,
                    response_json
                );

                let _ = socket.write_all(http_resp.as_bytes()).await;
            });
        }
    });

    MockServer {
        url: format!("http://{addr}/"),
        public_key_hex,
        state,
    }
}

fn build_client(server: &MockServer) -> EpicAuth {
    EpicAuth::builder()
        .name("TestApp")
        .ownerid("Owner12345")
        .version("1.0.0")
        .url(&server.url)
        .public_key(&server.public_key_hex)
        .build()
        .unwrap()
}

#[tokio::test]
async fn session_continuity_and_encapsulated_session_id() {
    let server = start_mock_server("sess_continuity_001").await;
    let app = build_client(&server);

    // Before init: methods reject immediately without contacting the server.
    assert!(!app.is_initialized());
    assert!(matches!(
        app.var("welcome").await,
        Err(EpicAuthError::NotInitialized)
    ));
    assert_eq!(server.state.total_calls.load(Ordering::SeqCst), 0);

    // Init once — session_id is captured internally.
    app.init().await.unwrap();
    assert!(app.is_initialized());
    assert_eq!(app.app_data().unwrap().num_users, 10);

    // Authenticate and perform session-bound operations without ever passing session_id.
    app.license(LicenseOptions::new("KEY-1").with_hwid("HWID-TEST"))
        .await
        .unwrap();
    assert!(app.is_authenticated());
    assert_eq!(app.user_data().unwrap().username, "alice");

    assert_eq!(app.var("endpoint").await.unwrap(), "val:endpoint");
    app.setvar("theme", "dark").await.unwrap();
    assert_eq!(app.getvar("theme").await.unwrap(), "dark");

    let stats = app.fetch_stats().await.unwrap();
    assert_eq!(stats.num_users, 42);
    assert_eq!(app.app_data().unwrap().num_users, 42);

    assert!(app.change_username("alice_renamed").await.unwrap());
    assert_eq!(app.user_data().unwrap().username, "alice_renamed");

    assert!(app.check().await.unwrap());

    // Logout clears session state cleanly.
    app.logout().await.unwrap();
    assert!(!app.is_initialized());
    assert!(!app.is_authenticated());
    assert!(app.user_data().is_none());
    assert!(matches!(
        app.check().await,
        Err(EpicAuthError::NotInitialized)
    ));

    // Verify every post-init request sent the exact encapsulated session_id.
    let recorded = server.state.recorded_sessions.lock().unwrap().clone();
    for (req_type, sid) in recorded {
        if req_type == "init" {
            assert_eq!(sid, None);
        } else {
            assert_eq!(
                sid.as_deref(),
                Some("sess_continuity_001"),
                "request `{req_type}` did not carry the active session_id"
            );
        }
    }
}

#[tokio::test]
async fn clones_share_session_across_concurrent_tasks() {
    let server = start_mock_server("sess_shared_002").await;
    let app = build_client(&server);
    let clone_a = app.clone();
    let clone_b = app.clone();

    app.init().await.unwrap();
    assert!(clone_a.is_initialized());
    assert!(clone_b.is_initialized());

    clone_a
        .license(LicenseOptions::new("KEY-1").with_hwid("HWID-TEST"))
        .await
        .unwrap();
    assert_eq!(clone_b.user_data().unwrap().username, "alice");

    // Run concurrent API calls on clones without any external Mutex.
    let t1 = tokio::spawn({
        let c = app.clone();
        async move { c.var("flag_a").await }
    });
    let t2 = tokio::spawn({
        let c = app.clone();
        async move { c.var("flag_b").await }
    });
    let t3 = tokio::spawn({
        let c = app.clone();
        async move { c.check().await }
    });

    assert_eq!(t1.await.unwrap().unwrap(), "val:flag_a");
    assert_eq!(t2.await.unwrap().unwrap(), "val:flag_b");
    assert!(t3.await.unwrap().unwrap());
}

#[tokio::test]
async fn double_init_is_rejected_even_under_concurrency() {
    let server = start_mock_server("sess_once_003").await;
    let app = build_client(&server);

    let (r1, r2) = tokio::join!(app.init(), app.init());
    let successes = [&r1, &r2].iter().filter(|r| r.is_ok()).count();
    let already_init = [&r1, &r2]
        .iter()
        .filter(|r| matches!(r, Err(EpicAuthError::AlreadyInitialized)))
        .count();

    assert_eq!(successes, 1);
    assert_eq!(already_init, 1);
    assert_eq!(server.state.init_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn invalid_and_expired_session_handling() {
    let server = start_mock_server("sess_expire_004").await;
    let app = build_client(&server);

    app.init().await.unwrap();
    assert!(app.check().await.unwrap());

    // Simulate server-side session expiration.
    server.state.session_expired.store(true, Ordering::SeqCst);
    let err = app.check().await.unwrap_err();
    assert!(
        matches!(err, EpicAuthError::ApiError(ref m) if m.contains("Session is not validated")),
        "unexpected error: {err:?}"
    );
    let err = app.var("secret").await.unwrap_err();
    assert!(matches!(err, EpicAuthError::ApiError(_)));

    // Simulate tampered server signature.
    server.state.session_expired.store(false, Ordering::SeqCst);
    server.state.tamper_signature.store(true, Ordering::SeqCst);
    let err = app.check().await.unwrap_err();
    assert!(matches!(err, EpicAuthError::SignatureVerificationFailed));
}

#[tokio::test]
async fn init_missing_session_id_fails_cleanly() {
    let server = start_mock_server("sess_missing_005").await;
    server
        .state
        .omit_init_session_id
        .store(true, Ordering::SeqCst);
    let app = build_client(&server);

    let err = app.init().await.unwrap_err();
    assert!(matches!(err, EpicAuthError::ApiError(_)));
    assert!(!app.is_initialized());
}

#[tokio::test]
async fn separate_instances_do_not_share_state() {
    let server = start_mock_server("sess_isolated_006").await;
    let app_a = build_client(&server);
    let app_b = build_client(&server);

    app_a.init().await.unwrap();
    assert!(app_a.is_initialized());
    assert!(!app_b.is_initialized());
    assert!(matches!(
        app_b.check().await,
        Err(EpicAuthError::NotInitialized)
    ));
}

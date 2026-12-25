# Session Lifecycle & Concurrency

The EpicAuth backend binds every authenticated request (`license`, `login`, `var`, `getvar`, `setvar`, `file`, `check`, `logout`, etc.) to a server-issued `session_id` created during `init()`.

The Rust SDK encapsulates this state inside `EpicAuth` so you never have to extract, store, or thread `session_id` manually.

---

## 1. How State Lives Inside `EpicAuth`

Internally, `EpicAuth` wraps an `Arc<EpicAuthInner>` containing:

- Immutable configuration (`name`, `ownerid`, `version`, `url`, `public_key`, HTTP client).
- A synchronized `SessionState` protected by `std::sync::RwLock`:
  - `session_id: Option<String>` (private — never exposed in getters or `Debug` output)
  - `initialized: bool`
  - `user_data: Option<EpicAuthUserData>`
  - `app_data: Option<EpicAuthAppData>`
- A `tokio::sync::Mutex<()>` dedicated exclusively to serializing session lifecycle transitions (`init()` and `logout()`).

Because `session_id` is private and injected automatically by every session-bound method:

- Calling any method before `app.init().await?` immediately returns `Err(EpicAuthError::NotInitialized)` without making a network request.
- Calling `app.init().await` a second time on an already-initialized instance (even concurrently from multiple tasks) returns `Err(EpicAuthError::AlreadyInitialized)` without creating a duplicate session.
- Calling `app.logout().await?` terminates the server session and clears `session_id`, `user_data`, and `initialized` across all clones of that instance.

---

## 2. Why All Calls Must Stay on the Same Instance

```text
EpicAuth::builder()...build()?  ──► Uninitialized instance
              │
              ▼
       app.init().await?        ──► Acquires & stores private `session_id`
              │
              ▼
  app.license(...) / login(...) ──► Binds HWID & populates `user_data()`
              │
              ▼
  app.var() / file() / check()  ──► Reuses encapsulated `session_id`
              │
              ▼
      app.logout().await?       ──► Invalidates session & resets state
```

**Do NOT construct a new `EpicAuth` instance inside helper functions, request handlers, or background tasks:**
- Two separately constructed `EpicAuth` instances do **not** share state (there are no global mutable statics).
- A fresh instance has no `session_id` and will fail with `EpicAuthError::NotInitialized` unless re-initialized, which creates a separate server session and can trigger rate-limiting or invalidate prior credentials.

---

## 3. Thread Safety, Async Concurrency & Cloning (`Send + Sync + Clone`)

`EpicAuth` implements `Clone`, `Send`, and `Sync`, and **all methods take `&self`**:

- **No `mut` required**: `let app = EpicAuth::builder()...build()?;`
- **No `Arc<tokio::sync::Mutex<EpicAuth>>` required**: Cloning `EpicAuth` (`app.clone()`) is a cheap `Arc` clone that shares the **exact same** session state and HTTP connection pool.
- **Concurrent requests work out of the box**: The internal `RwLock` is only held briefly in memory to read the `session_id` string — never across `.await` points — so multiple tasks can execute `var()`, `file()`, `check()`, and `log()` concurrently.

### Sharing Across Tokio Tasks

```rust
use epicauth::{EpicAuth, LicenseOptions};

async fn run(app: EpicAuth) -> Result<(), Box<dyn std::error::Error>> {
    app.init().await?;
    app.license(LicenseOptions::new("XXXX-XXXX-XXXX-XXXX")).await?;

    // Clone shares the exact same session
    let worker = app.clone();
    let handle = tokio::spawn(async move {
        let valid = worker.check().await?;
        Ok::<bool, epicauth::EpicAuthError>(valid)
    });

    // Run another call concurrently on the original handle
    let flag = app.var("feature_flag").await?;
    println!("Flag: {flag}");
    println!("Session valid: {}", handle.await??);

    Ok(())
}
```

### Sharing in Web Frameworks or GUI Apps

- **Axum / Actix / Rocket**: Store `EpicAuth` directly in application state (`State<EpicAuth>`).
- **Tauri / Slint / egui**: Pass `app.clone()` into managed state or event callbacks.
- **Process-wide singleton (if dependency injection isn't practical)**: Use `std::sync::OnceLock<EpicAuth>` — no outer `Mutex` needed.

# AI Assistant Integration Guide (`epicauth` Rust SDK)

This document defines strict rules for AI coding assistants (Cursor, Antigravity, GitHub Copilot, Claude, ChatGPT, etc.) integrating the `epicauth` Rust crate into a user's project.

---

## 1. Mandatory Rule: Ask the User for Real Credentials First

**NEVER silently hardcode fake or placeholder credentials and present the integration as ready-to-run.**

Before generating final working integration code, you **MUST ask the user** for their EpicAuth application credentials:

1. **`name`** — Application Name
2. **`ownerid`** — Owner ID (note the exact builder setter is `.ownerid(...)`, **not** `.owner_id(...)`)
3. **`version`** — Application Version (e.g., `"1.0.0"`)
4. **`secret`** — *Only* if the user's chosen API version or custom backend flow requires one (the default EpicAuth API v1.3 used by this Rust SDK does **not** require or accept a `secret` field on `EpicAuthBuilder`).

If the user has not provided real credentials yet, you may show a structural skeleton using `std::env::var(...)` accompanied by an explicit note asking them to supply their real values from **https://epicauth.cc/app**, but never present it as ready-to-run without asking first.

Direct the user to obtain these values from the EpicAuth Dashboard:

> **https://epicauth.cc/app**
> - **App Name (`name`)**: Manage Applications → Application Name
> - **Owner ID (`ownerid`)**: Account Settings → OwnerID
> - **Version (`version`)**: Your application's configured version (e.g., `1.0.0`)

### Credential Storage Best Practice

- **Prefer environment variables or a `.env` file** loaded via `std::env::var(...)` (or `dotenvy`) rather than committing credentials directly to source control:
  - App config: `EPICAUTH_APP_NAME`, `EPICAUTH_OWNER_ID`, `EPICAUTH_APP_VERSION`
  - Auth inputs: `EPICAUTH_LICENSE` (for license flows), or `EPICAUTH_USERNAME` / `EPICAUTH_PASSWORD` (for login flows)
- Ensure `.env` is listed in `.gitignore`.

---

## 2. Mandatory Rule: Single-Instance Session Lifecycle

`EpicAuth` encapsulates server-side session state (`session_id`, `initialized`, `user_data`, `app_data`) inside the client instance.

- **Build once, `init()` once**: Create `EpicAuth` once at startup via `EpicAuth::builder()...build()?`, call `app.init().await?` once, and reuse that **same** instance for every subsequent call (`license`, `login`, `register`, `var`, `getvar`, `setvar`, `file`, `check`, `logout`, etc.).
- **Never recreate `EpicAuth` per request or per function**: Constructing a new `EpicAuth` starts an uninitialized instance with no `session_id`. Re-running `init()` creates duplicate server sessions and risks rate-limiting or session invalidation.
- **Multi-app exception**: The single-instance rule means **one `EpicAuth` instance per EpicAuth application**. Only construct separate `EpicAuth` instances if the same process intentionally connects to *different* EpicAuth applications.
- **Never pass `session_id` manually**: `session_id` is private and automatically attached to every session-bound request.
- **Do not use `mut` or `Arc<Mutex<EpicAuth>>`**:
  - All methods on `EpicAuth` take `&self` (`let app = ...;`, no `mut` needed).
  - `EpicAuth` is `Clone + Send + Sync` (backed by an internal `Arc`). Calling `app.clone()` is cheap and points to the **exact same session**, so pass clones directly into `tokio::spawn` tasks, GUI callbacks, or web framework state (e.g., Axum `State<EpicAuth>`, Tauri `app.manage(auth)`).

---

## 3. Verified API Quick-Check (Avoid Common Hallucinations)

Always verify your generated Rust code against these exact names and signatures:

| Concept | Correct Rust API | Common Mistake to Avoid |
|---|---|---|
| Builder owner setter | `.ownerid("...")` | `.owner_id("...")` (does not exist) |
| Binding mutability | `let app = EpicAuth::builder()...build()?;` | `let mut app = ...` (triggers `unused_mut` warning) |
| Sharing across tasks | `let handle = app.clone();` | `Arc<tokio::sync::Mutex<EpicAuth>>` (unnecessary) |
| Reading user data | `app.user_data()` (returns owned snapshot `Option<EpicAuthUserData>`, not a borrowed guard) | `app.user_data` (private field) or treating it as a lock guard / `&EpicAuthUserData` |
| Reading app stats | `app.app_data()` (returns owned snapshot `Option<EpicAuthAppData>`, not a borrowed guard) | `app.app_data` (private field) or treating it as a lock guard / `&EpicAuthAppData` |
| Checking init state | `app.is_initialized()` or `app.check_init()?` | `app.initialized` (private) or `app.checkinit()` (deprecated) |
| License auth | `app.license(LicenseOptions::new(key)).await?` | Passing `&str` directly to `license()` |
| User login + 2FA | `app.login(LoginOptions::new(u, p).with_code(code)).await?` | Mutating fields manually when `.with_code()` exists |
| Error type | `epicauth::EpicAuthError` | Inventing `Error` or `AuthError` |

---

## 4. Reference Integration Template

```rust
use epicauth::{EpicAuth, LicenseOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let app = EpicAuth::builder()
        .name(std::env::var("EPICAUTH_APP_NAME")?)
        .ownerid(std::env::var("EPICAUTH_OWNER_ID")?)
        .version(std::env::var("EPICAUTH_APP_VERSION")?)
        .build()?;

    // 1. Initialize once at startup
    app.init().await?;

    // 2. Authenticate on the same instance
    let license_key = std::env::var("EPICAUTH_LICENSE")?;
    app.license(LicenseOptions::new(license_key)).await?;

    if let Some(user) = app.user_data() {
        println!("Logged in as {} (subscription: {})", user.username, user.subscription);
    }

    // 3. Share the same session across async tasks via .clone()
    let bg_app = app.clone();
    tokio::spawn(async move {
        if let Ok(valid) = bg_app.check().await {
            println!("Background session check: {valid}");
        }
    });

    Ok(())
}
```

For full details, see [docs/getting-started.md](docs/getting-started.md), [docs/session-lifecycle.md](docs/session-lifecycle.md), and [docs/api-reference.md](docs/api-reference.md).

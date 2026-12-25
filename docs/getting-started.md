# Getting Started with `epicauth`

This guide walks through installing the `epicauth` Rust SDK, obtaining your application credentials from the EpicAuth Dashboard, and running a minimal working integration.

---

## 1. Add Dependencies

Add `epicauth` and `tokio` to your `Cargo.toml`:

```toml
[dependencies]
epicauth = "0.2"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Or with `cargo add`:

```bash
cargo add epicauth
cargo add tokio --features macros,rt-multi-thread
```

> **Crate features & TLS:** `epicauth` requires no extra Cargo feature flags and uses `reqwest` with pure-Rust `rustls-tls` by default (no system OpenSSL installation needed). Only an async runtime such as `tokio` is required in your application.

---

## 2. Get Your Credentials from the EpicAuth Dashboard

Sign in to **[https://epicauth.cc/app](https://epicauth.cc/app)** and select your application to gather:

- **`name`** — Your Application Name (*Manage Applications → Application Name*)
- **`ownerid`** — Your Owner ID (*Account Settings → OwnerID*)
- **`version`** — Your configured Application Version (e.g., `1.0.0`)

> **Tip:** Store credentials in environment variables or a `.env` file (excluded from git) rather than hardcoding them in source files:
>
> ```bash
> EPICAUTH_APP_NAME=YourAppName
> EPICAUTH_OWNER_ID=YourOwnerId
> EPICAUTH_APP_VERSION=1.0.0
>
> # For license authentication:
> EPICAUTH_LICENSE=XXXX-XXXX-XXXX-XXXX
>
> # Or for username/password login:
> EPICAUTH_USERNAME=your_username
> EPICAUTH_PASSWORD=your_password
> ```

---

## 3. Initialize the Client and Authenticate

Build **one** `EpicAuth` instance using `EpicAuth::builder()`, call `app.init().await?` once at startup, and run all subsequent calls (`license`, `login`, `var`, `file`, etc.) on that same instance:

```rust
use epicauth::{EpicAuth, LicenseOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Configure and build the client (no `mut` needed)
    let app = EpicAuth::builder()
        .name(std::env::var("EPICAUTH_APP_NAME")?)
        .ownerid(std::env::var("EPICAUTH_OWNER_ID")?)
        .version(std::env::var("EPICAUTH_APP_VERSION")?)
        .build()?;

    // 2. Establish the server session once
    app.init().await?;

    // 3. Authenticate with a license key on the same instance.
    // `LicenseOptions::new` accepts `impl Into<String>` (both `String` and `&str`).
    // `license()` returns `Result<(), EpicAuthError>` and updates internal user state.
    let license_key = std::env::var("EPICAUTH_LICENSE")?;
    app.license(LicenseOptions::new(license_key)).await?;

    // 4. `user_data()` returns an owned snapshot (`Option<EpicAuthUserData>`) from this instance
    if let Some(user) = app.user_data() {
        println!("Welcome, {}!", user.username);
        println!("Subscription: {}", user.subscription);
        println!("HWID: {}", user.hwid);
        println!("Expires: {}", user.expires);
    }

    // 5. Perform additional session-bound operations
    let valid = app.check().await?;
    println!("Session valid: {valid}");

    Ok(())
}
```

### Username & Password Login (with Optional 2FA)

```rust
use epicauth::{EpicAuth, LoginOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let app = EpicAuth::builder()
        .name(std::env::var("EPICAUTH_APP_NAME")?)
        .ownerid(std::env::var("EPICAUTH_OWNER_ID")?)
        .version(std::env::var("EPICAUTH_APP_VERSION")?)
        .build()?;

    app.init().await?;

    // `LoginOptions::new` accepts `impl Into<String>` (both `String` and `&str`).
    // `login()` returns `Result<(), EpicAuthError>` and populates `user_data()` on this instance.
    let opts = LoginOptions::new(
        std::env::var("EPICAUTH_USERNAME")?,
        std::env::var("EPICAUTH_PASSWORD")?,
    )
    .with_code("123456"); // Optional 2FA code
    app.login(opts).await?;

    // Read the latest owned user snapshot stored on the same instance
    if let Some(user) = app.user_data() {
        println!("Logged in as {}", user.username);
    }

    Ok(())
}
```

---

## Next Steps

- Understand how `session_id` and concurrency work: [Session Lifecycle](session-lifecycle.md)
- Browse every method, option builder, and error type: [API Reference](api-reference.md)
- Review cryptographic verification & HWID details: [Architecture](ARCHITECTURE.md)

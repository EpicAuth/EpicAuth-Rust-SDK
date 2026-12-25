# Getting Started with `epicauth`

This guide walks through installing the `epicauth` Rust SDK, obtaining your application credentials from the EpicAuth Dashboard, and running a minimal working integration.

---

## 1. Add Dependencies

Add `epicauth` and `tokio` to your `Cargo.toml`:

```toml
[dependencies]
epicauth = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Or with `cargo add`:

```bash
cargo add epicauth
cargo add tokio --features macros,rt-multi-thread
```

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
> EPICAUTH_LICENSE=XXXX-XXXX-XXXX-XXXX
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

    // 3. Authenticate with a license key on the same instance
    let license_key = std::env::var("EPICAUTH_LICENSE")?;
    app.license(LicenseOptions::new(license_key)).await?;

    // 4. Read authenticated user metadata via getters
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

    let opts = LoginOptions::new("username", "password").with_code("123456");
    app.login(opts).await?;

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

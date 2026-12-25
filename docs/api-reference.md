# EpicAuth Rust SDK — API Reference

Concise reference for the refactored `epicauth` Rust SDK. All client methods take `&self` and return `Result<_, EpicAuthError>` (except synchronous state getters).

---

## Client Construction

### `EpicAuth::builder()` → `EpicAuthBuilder`

```rust
let app = EpicAuth::builder()
    .name("YourAppName")                      // required
    .ownerid("YourOwnerId")                   // required (note: `ownerid`, not `owner_id`)
    .version("1.0.0")                         // required
    .hash_to_check("sha256_binary_hash")      // optional
    .url("https://epicauth.cc/api/1.3/")      // optional (default: https://epicauth.cc/api/1.3/)
    .path("token.txt")                        // optional token file path
    .exit_on_error(false)                     // optional (default: false)
    .logging_enabled(false)                   // optional (default: false)
    .public_key("ed25519_hex_public_key")     // optional (default: official EpicAuth key)
    .build()?;
```

### `EpicAuth::new(options: EpicAuthOptions)`

```rust
use epicauth::{EpicAuth, EpicAuthOptions};

let app = EpicAuth::new(EpicAuthOptions::new("YourAppName", "YourOwnerId", "1.0.0"))?;
```

---

## State & Configuration Getters (Synchronous, `&self`)

`EpicAuth` is `Clone + Send + Sync + Debug`. Internal session fields (including `session_id`) are private.

| Method | Return Type | Description |
|---|---|---|
| `is_initialized(&self)` | `bool` | `true` if `init()` succeeded and a session is active. |
| `is_authenticated(&self)` | `bool` | `true` if `user_data` is populated (`license`, `login`, or `register` succeeded). |
| `user_data(&self)` | `Option<EpicAuthUserData>` | Cloned snapshot of the authenticated user's metadata. |
| `app_data(&self)` | `Option<EpicAuthAppData>` | Cloned snapshot of cached application statistics. |
| `check_init(&self)` | `Result<(), EpicAuthError>` | Returns `Err(EpicAuthError::NotInitialized)` if no active session exists. |
| `get_hwid(&self)` | `String` | Computes the hardware ID for the current machine. |
| `name(&self)` | `&str` | Configured application name. |
| `ownerid(&self)` | `&str` | Configured owner ID. |
| `version(&self)` | `&str` | Configured application version. |
| `url(&self)` | `&str` | Configured API endpoint URL. |

> `checkinit(&self)` is deprecated in favor of `check_init(&self)` or `is_initialized(&self)`.

---

## Async Session & Auth Methods (`&self`)

### Lifecycle & Authentication

| Method | Signature | Description |
|---|---|---|
| `init` | `async fn init(&self) -> Result<(), EpicAuthError>` | Initializes the session once and caches `app_data` if returned. |
| `license` | `async fn license(&self, options: LicenseOptions) -> Result<(), EpicAuthError>` | Authenticates with a license key and populates `user_data()`. |
| `login` | `async fn login(&self, options: LoginOptions) -> Result<(), EpicAuthError>` | Authenticates with username/password (and optional 2FA code) and populates `user_data()`. |
| `register` | `async fn register(&self, options: RegisterOptions) -> Result<(), EpicAuthError>` | Registers a new account with a license key and populates `user_data()`. |
| `upgrade` | `async fn upgrade(&self, options: UpgradeOptions) -> Result<String, EpicAuthError>` | Applies an unused license key to upgrade an existing user's subscription. |
| `check` | `async fn check(&self) -> Result<bool, EpicAuthError>` | Validates that the active session is still valid on the server. |
| `checkblacklist` | `async fn checkblacklist(&self) -> Result<bool, EpicAuthError>` | Returns `Ok(false)` if clean, or `Err(EpicAuthError::ApiError(_))` if blacklisted. |
| `logout` | `async fn logout(&self) -> Result<(), EpicAuthError>` | Terminates the server session and resets local session state across all clones. |
| `ban` | `async fn ban(&self) -> Result<(), EpicAuthError>` | Bans the currently authenticated user. |

### Variables, Files, Webhooks & Logging

| Method | Signature | Description |
|---|---|---|
| `var` | `async fn var(&self, name: &str) -> Result<String, EpicAuthError>` | Fetches a global dashboard variable. |
| `getvar` | `async fn getvar(&self, name: &str) -> Result<String, EpicAuthError>` | Fetches a user-scoped variable. |
| `setvar` | `async fn setvar(&self, name: &str, value: &str) -> Result<(), EpicAuthError>` | Sets a user-scoped variable. |
| `file` | `async fn file(&self, id: &str) -> Result<Vec<u8>, EpicAuthError>` | Downloads a protected binary file by ID. |
| `webhook` | `async fn webhook(&self, options: WebhookOptions) -> Result<String, EpicAuthError>` | Triggers a server-configured webhook. |
| `log` | `async fn log(&self, message: &str) -> Result<(), EpicAuthError>` | Sends an audit log message with the machine's username. |

### Stats, Chat, Account & 2FA

| Method | Signature | Description |
|---|---|---|
| `fetch_stats` | `async fn fetch_stats(&self) -> Result<EpicAuthAppData, EpicAuthError>` | Fetches and caches application statistics. |
| `fetch_online` | `async fn fetch_online(&self) -> Result<Option<u64>, EpicAuthError>` | Fetches the current count of online users. |
| `chat_get` | `async fn chat_get(&self, channel: &str) -> Result<Vec<ChatMessage>, EpicAuthError>` | Reads messages from a chat channel. |
| `chat_send` | `async fn chat_send(&self, channel: &str, message: &str) -> Result<bool, EpicAuthError>` | Sends a message to a chat channel. |
| `change_username` | `async fn change_username(&self, new_username: &str) -> Result<bool, EpicAuthError>` | Updates the user's username on the server and in cached `user_data()`. |
| `enable_2fa` | `async fn enable_2fa(&self, code: Option<&str>) -> Result<Option<TwoFactorData>, EpicAuthError>` | Initiates (`None`) or confirms (`Some(code)`) 2FA enrollment. |
| `disable_2fa` | `async fn disable_2fa(&self, code: &str) -> Result<(), EpicAuthError>` | Disables 2FA using a valid verification code. |

---

## Option Builders

```rust
LicenseOptions::new("XXXX-XXXX-XXXX-XXXX")
    .with_code("123456")      // optional 2FA code
    .with_hwid("custom-hwid") // optional HWID override

LoginOptions::new("username", "password")
    .with_code("123456")      // optional 2FA code
    .with_hwid("custom-hwid") // optional HWID override

RegisterOptions::new("username", "password", "XXXX-XXXX-XXXX-XXXX")
    .with_hwid("custom-hwid") // optional HWID override

UpgradeOptions::new("username", "XXXX-XXXX-XXXX-XXXX")

WebhookOptions::new("webhook_id", "param=value")
    .with_body(r#"{"event":"launch"}"#)
    .with_content_type("application/json")
```

---

## Data Models

```rust
pub struct EpicAuthUserData {
    pub username: String,
    pub ip: String,
    pub hwid: String,
    pub expires: i64,
    pub createdate: i64,
    pub lastlogin: i64,
    pub subscription: String,
    pub subscriptions: Vec<EpicAuthSubscription>,
}

pub struct EpicAuthSubscription {
    pub subscription: String,
    pub key: String,
    pub expiry: String,
    pub timeleft: i64,
    pub level: String,
}

pub struct EpicAuthAppData {
    pub num_users: u64,
    pub num_keys: u64,
    pub app_ver: String,
    pub customer_panel: String,
    pub online_users: u64,
}

pub struct ChatMessage {
    pub author: String,
    pub message: String,
    pub timestamp: i64,
}

pub struct TwoFactorData {
    pub secret_code: String,
    pub qr_code: String,
}
```

---

## Error Handling (`EpicAuthError`)

```rust
pub enum EpicAuthError {
    InvalidApplication,
    OutdatedVersionWithUrl { download_url: String },
    OutdatedVersion,
    NotInitialized,
    AlreadyInitialized,
    MissingSignatureHeaders,
    ClockDesync { diff: i64 },
    SignatureVerificationFailed,
    ApiError(String),
    HttpError(reqwest::Error),
    JsonError(serde_json::Error),
    IoError(std::io::Error),
    CryptoError(String),
    MissingSubscriptions,
    ConfigError(String),
}
```

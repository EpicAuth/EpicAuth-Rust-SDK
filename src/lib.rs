//! Official Rust SDK for [EpicAuth](https://epicauth.cc) — licensing, authentication,
//! HWID locking, remote variables, protected files, and Ed25519-verified sessions.
//!
//! # Session Lifecycle & Ownership
//!
//! All EpicAuth operations share server-side session state (including the internal
//! `session_id`, authenticated user metadata, and cached application stats).
//!
//! - Create **one** [`EpicAuth`] instance via [`EpicAuth::builder`] or [`EpicAuth::new`].
//! - Call [`EpicAuth::init`] once at startup to establish the session.
//! - Perform all subsequent operations (`license`, `login`, `var`, `file`, `check`, etc.)
//!   on that same instance — internal state such as `session_id` is encapsulated and
//!   automatically included on every request.
//! - Never construct a second [`EpicAuth`] instance to continue an existing session.
//!
//! # Concurrency & Thread Safety (`Send + Sync + Clone`)
//!
//! [`EpicAuth`] is backed by an internal `Arc` and synchronized session state, so it is
//! **`Send + Sync + Clone`**:
//!
//! - All methods take `&self` — no `mut` binding or external `Arc<Mutex<EpicAuth>>` wrapper
//!   is required.
//! - Calling `.clone()` on an [`EpicAuth`] instance is cheap and returns another handle
//!   pointing to the **exact same session**. Passing clones into `tokio::spawn` tasks,
//!   GUI callbacks, or web handlers keeps every call bound to the same session lifecycle.
//! - Concurrent read/API calls (`var`, `file`, `check`, `log`, etc.) can execute in parallel
//!   without holding a lock across network I/O, while lifecycle transitions (`init`, `logout`)
//!   are serialized internally to prevent duplicate sessions.
//!
//! # Quick Start
//!
//! ```no_run
//! use epicauth::{EpicAuth, LicenseOptions};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let app = EpicAuth::builder()
//!         .name("YourAppName")
//!         .ownerid("YourOwnerId")
//!         .version("1.0.0")
//!         .build()?;
//!
//!     app.init().await?;
//!     app.license(LicenseOptions::new("XXXX-XXXX-XXXX-XXXX")).await?;
//!
//!     if let Some(user) = app.user_data() {
//!         println!("Welcome, {} ({})!", user.username, user.subscription);
//!     }
//!
//!     // Clone freely to share the same session across tasks:
//!     let bg = app.clone();
//!     tokio::spawn(async move {
//!         let _ = bg.check().await;
//!     });
//!
//!     Ok(())
//! }
//! ```

pub mod client;
pub mod crypto;
pub mod error;
pub mod hwid;
pub mod logger;
pub mod types;

pub use client::{EpicAuth, EpicAuthBuilder};
pub use error::EpicAuthError;
pub use hwid::get_hwid;
pub use types::*;

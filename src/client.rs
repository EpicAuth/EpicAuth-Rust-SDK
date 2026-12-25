use crate::crypto::{sha256_hex, verify_signature};
use crate::error::EpicAuthError;
use crate::hwid::get_hwid;
use crate::logger::log_event;
use crate::types::models::{
    ChatMessage, EpicAuthAppData, EpicAuthSubscription, EpicAuthUserData, TwoFactorData,
};
use crate::types::options::{
    EpicAuthOptions, LicenseOptions, LoginOptions, RegisterOptions, UpgradeOptions, WebhookOptions,
};
use crate::types::responses::{RawApiResponse, RawUserInfo};
use chrono::Utc;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

const DEFAULT_URL: &str = "https://epicauth.cc/api/1.3/";
const DEFAULT_PUBLIC_KEY: &str = "95b38710f40927b16528a073b87d942e03bd4578d49963a19ebae177945f89ac";

#[derive(Default)]
struct SessionState {
    session_id: Option<String>,
    initialized: bool,
    user_data: Option<EpicAuthUserData>,
    app_data: Option<EpicAuthAppData>,
}

struct EpicAuthInner {
    name: String,
    ownerid: String,
    version: String,
    hash_to_check: Option<String>,
    url: String,
    path: Option<String>,
    exit_on_error: bool,
    public_key: String,
    logging_enabled: bool,
    http_client: reqwest::Client,
    state: RwLock<SessionState>,
    lifecycle_lock: tokio::sync::Mutex<()>,
}

/// Stateful client for the EpicAuth API.
///
/// # Session Lifecycle
///
/// An [`EpicAuth`] instance owns its server-side session state (including the internal
/// `session_id`, authenticated user metadata, and cached application stats). Call
/// [`init`](Self::init) once at application startup, then invoke all subsequent operations
/// on the same instance (or clones of it).
///
/// Internal session fields such as `session_id` are fully encapsulated and are never
/// exposed or threaded manually through public methods.
///
/// # Thread Safety & Cloning
///
/// [`EpicAuth`] is cheaply [`Clone`], [`Send`], and [`Sync`]. Cloning an [`EpicAuth`]
/// handle shares the **same underlying session** via an internal `Arc` — you do not need
/// to wrap it in `Arc<tokio::sync::Mutex<EpicAuth>>`.
///
/// - All API methods take `&self`, allowing concurrent requests on the same session.
/// - Lifecycle transitions ([`init`](Self::init) and [`logout`](Self::logout)) are
///   serialized internally so concurrent tasks cannot race to create duplicate sessions.
/// - Creating a *new* [`EpicAuth`] via [`EpicAuth::builder`] or [`EpicAuth::new`] starts
///   an independent, uninitialized instance with no shared state.
#[derive(Clone)]
pub struct EpicAuth {
    inner: Arc<EpicAuthInner>,
}

impl fmt::Debug for EpicAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.read_state();
        f.debug_struct("EpicAuth")
            .field("name", &self.inner.name)
            .field("ownerid", &self.inner.ownerid)
            .field("version", &self.inner.version)
            .field("url", &self.inner.url)
            .field("initialized", &state.initialized)
            .field("authenticated", &state.user_data.is_some())
            .finish()
    }
}

/// Fluent builder for constructing an [`EpicAuth`] client.
pub struct EpicAuthBuilder {
    options: EpicAuthOptions,
}

impl EpicAuthBuilder {
    /// Creates a new [`EpicAuthBuilder`] with default settings.
    pub fn new() -> Self {
        Self {
            options: EpicAuthOptions {
                name: String::new(),
                ownerid: String::new(),
                version: String::new(),
                hash_to_check: None,
                url: None,
                path: None,
                exit_on_error: Some(false),
                logging_enabled: Some(false),
                public_key: None,
            },
        }
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.options.name = name.into();
        self
    }

    pub fn ownerid(mut self, ownerid: impl Into<String>) -> Self {
        self.options.ownerid = ownerid.into();
        self
    }

    pub fn version(mut self, version: impl Into<String>) -> Self {
        self.options.version = version.into();
        self
    }

    pub fn hash_to_check(mut self, hash: impl Into<String>) -> Self {
        self.options.hash_to_check = Some(hash.into());
        self
    }

    pub fn url(mut self, url: impl Into<String>) -> Self {
        self.options.url = Some(url.into());
        self
    }

    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.options.path = Some(path.into());
        self
    }

    pub fn exit_on_error(mut self, exit: bool) -> Self {
        self.options.exit_on_error = Some(exit);
        self
    }

    pub fn logging_enabled(mut self, enabled: bool) -> Self {
        self.options.logging_enabled = Some(enabled);
        self
    }

    pub fn public_key(mut self, key: impl Into<String>) -> Self {
        self.options.public_key = Some(key.into());
        self
    }

    /// Validates configuration and builds a new uninitialized [`EpicAuth`] instance.
    pub fn build(self) -> Result<EpicAuth, EpicAuthError> {
        EpicAuth::new(self.options)
    }
}

impl Default for EpicAuthBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl EpicAuth {
    /// Returns a new [`EpicAuthBuilder`].
    pub fn builder() -> EpicAuthBuilder {
        EpicAuthBuilder::new()
    }

    /// Constructs a new uninitialized [`EpicAuth`] instance from [`EpicAuthOptions`].
    pub fn new(options: EpicAuthOptions) -> Result<Self, EpicAuthError> {
        if options.name.trim().is_empty() {
            return Err(EpicAuthError::ConfigError("Name is required".to_string()));
        }
        if options.ownerid.trim().is_empty() {
            return Err(EpicAuthError::ConfigError(
                "Owner ID is required".to_string(),
            ));
        }
        if options.version.trim().is_empty() {
            return Err(EpicAuthError::ConfigError(
                "Version is required".to_string(),
            ));
        }

        let url = options.url.unwrap_or_else(|| DEFAULT_URL.to_string());
        let public_key = options
            .public_key
            .unwrap_or_else(|| DEFAULT_PUBLIC_KEY.to_string());
        let exit_on_error = options.exit_on_error.unwrap_or(false);
        let logging_enabled = options.logging_enabled.unwrap_or(false);

        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()?;

        Ok(Self {
            inner: Arc::new(EpicAuthInner {
                name: options.name,
                ownerid: options.ownerid,
                version: options.version,
                hash_to_check: options.hash_to_check,
                url,
                path: options.path,
                exit_on_error,
                public_key,
                logging_enabled,
                http_client,
                state: RwLock::new(SessionState::default()),
                lifecycle_lock: tokio::sync::Mutex::new(()),
            }),
        })
    }

    /// Returns the configured application name.
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// Returns the configured owner ID.
    pub fn ownerid(&self) -> &str {
        &self.inner.ownerid
    }

    /// Returns the configured application version.
    pub fn version(&self) -> &str {
        &self.inner.version
    }

    /// Returns the configured API base URL.
    pub fn url(&self) -> &str {
        &self.inner.url
    }

    /// Returns `true` if [`init`](Self::init) has completed and an active session is held.
    pub fn is_initialized(&self) -> bool {
        let state = self.read_state();
        state.initialized && state.session_id.is_some()
    }

    /// Returns `true` if a user is currently authenticated on this instance.
    pub fn is_authenticated(&self) -> bool {
        self.read_state().user_data.is_some()
    }

    /// Returns a snapshot of the authenticated user's data, if any.
    pub fn user_data(&self) -> Option<EpicAuthUserData> {
        self.read_state().user_data.clone()
    }

    /// Returns a snapshot of the cached application statistics, if available.
    pub fn app_data(&self) -> Option<EpicAuthAppData> {
        self.read_state().app_data.clone()
    }

    /// Verifies that this instance has an active initialized session.
    pub fn check_init(&self) -> Result<(), EpicAuthError> {
        if !self.is_initialized() {
            return self.fail(EpicAuthError::NotInitialized);
        }
        Ok(())
    }

    /// Deprecated alias for [`check_init`](Self::check_init).
    #[deprecated(
        since = "0.2.0",
        note = "use `check_init()` or `is_initialized()` instead"
    )]
    pub fn checkinit(&self) -> Result<(), EpicAuthError> {
        self.check_init()
    }

    /// Returns the hardware identifier (HWID) for the current machine.
    pub fn get_hwid(&self) -> String {
        get_hwid()
    }

    /// Initializes the EpicAuth session for this instance.
    ///
    /// Must be called **once** before invoking any session-bound methods. Subsequent calls
    /// on an already-initialized instance (or any clone of it) return
    /// [`EpicAuthError::AlreadyInitialized`].
    pub async fn init(&self) -> Result<(), EpicAuthError> {
        let _guard = self.inner.lifecycle_lock.lock().await;

        if self.is_initialized() {
            return self.fail(EpicAuthError::AlreadyInitialized);
        }

        let mut token = String::new();
        let mut thash = String::new();

        if let Some(ref path) = self.inner.path {
            match std::fs::read_to_string(path) {
                Ok(content) => {
                    token = content.trim().to_string();
                    thash = sha256_hex(token.as_bytes());
                }
                Err(err) => {
                    return self.fail(EpicAuthError::IoError(err));
                }
            }
        }

        let mut params = HashMap::new();
        params.insert("type", "init");
        params.insert("ownerid", self.inner.ownerid.as_str());
        params.insert("version", self.inner.version.as_str());
        params.insert("name", self.inner.name.as_str());

        if let Some(ref hash) = self.inner.hash_to_check {
            params.insert("hash", hash.as_str());
        }
        if self.inner.path.is_some() {
            params.insert("token", token.as_str());
            params.insert("thash", thash.as_str());
        }

        let response = self.request("init", params).await?;

        if let Some(msg) = &response.message {
            if msg == "invalidver" {
                if let Some(ref dl) = response.download {
                    return self.fail(EpicAuthError::OutdatedVersionWithUrl {
                        download_url: dl.clone(),
                    });
                } else {
                    return self.fail(EpicAuthError::OutdatedVersion);
                }
            }
        }

        if !response.success {
            return self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "Init failed".into()),
            ));
        }

        let sid = match response.sessionid.filter(|s| !s.trim().is_empty()) {
            Some(sid) => sid,
            None => {
                return self.fail(EpicAuthError::ApiError(
                    "Server response missing sessionid".into(),
                ));
            }
        };

        let mut state = self.write_state();
        state.session_id = Some(sid);
        state.initialized = true;

        if let Some(appinfo) = response.appinfo {
            state.app_data = Some(EpicAuthAppData {
                num_users: appinfo.num_users,
                num_keys: appinfo.num_keys,
                app_ver: appinfo.version,
                customer_panel: appinfo.customer_panel_link,
                online_users: appinfo.num_online_users,
            });
        }

        Ok(())
    }

    /// Authenticates an existing user with username and password on the active session.
    pub async fn login(&self, options: LoginOptions) -> Result<(), EpicAuthError> {
        let hwid = options.hwid.unwrap_or_else(|| self.get_hwid());
        let mut extra = vec![
            ("username", options.username.as_str()),
            ("pass", options.password.as_str()),
            ("hwid", hwid.as_str()),
        ];
        if let Some(ref code) = options.code {
            extra.push(("code", code.as_str()));
        }

        let response = self.session_request("login", &extra).await?;
        if response.success {
            if let Some(info) = response.info {
                self.load_user_data(info)?;
                Ok(())
            } else {
                self.fail(EpicAuthError::MissingSubscriptions)
            }
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "Login failed".into()),
            ))
        }
    }

    /// Authenticates using a license key on the active session.
    pub async fn license(&self, options: LicenseOptions) -> Result<(), EpicAuthError> {
        let hwid = options.hwid.unwrap_or_else(|| self.get_hwid());
        let mut extra = vec![
            ("key", options.license.as_str()),
            ("hwid", hwid.as_str()),
        ];
        if let Some(ref code) = options.code {
            extra.push(("code", code.as_str()));
        }

        let response = self.session_request("license", &extra).await?;
        if response.success {
            if let Some(info) = response.info {
                self.load_user_data(info)?;
                Ok(())
            } else {
                self.fail(EpicAuthError::MissingSubscriptions)
            }
        } else {
            self.fail(EpicAuthError::ApiError(
                response
                    .message
                    .unwrap_or_else(|| "License verification failed".into()),
            ))
        }
    }

    /// Registers a new user account with a license key on the active session.
    pub async fn register(&self, options: RegisterOptions) -> Result<(), EpicAuthError> {
        let hwid = options.hwid.unwrap_or_else(|| self.get_hwid());
        let extra = [
            ("username", options.username.as_str()),
            ("pass", options.password.as_str()),
            ("key", options.license.as_str()),
            ("hwid", hwid.as_str()),
        ];

        let response = self.session_request("register", &extra).await?;
        if response.success {
            if let Some(info) = response.info {
                self.load_user_data(info)?;
                Ok(())
            } else {
                self.fail(EpicAuthError::MissingSubscriptions)
            }
        } else {
            self.fail(EpicAuthError::ApiError(
                response
                    .message
                    .unwrap_or_else(|| "Registration failed".into()),
            ))
        }
    }

    /// Applies an unused license key to upgrade an existing user's subscription.
    pub async fn upgrade(&self, options: UpgradeOptions) -> Result<String, EpicAuthError> {
        let extra = [
            ("username", options.username.as_str()),
            ("key", options.license.as_str()),
        ];

        let response = self.session_request("upgrade", &extra).await?;
        if response.success {
            Ok(response
                .message
                .unwrap_or_else(|| "Restart the application to apply the changes.".to_string()))
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "Upgrade failed".into()),
            ))
        }
    }

    /// Retrieves a global server-side variable defined in the EpicAuth dashboard.
    pub async fn var(&self, name: &str) -> Result<String, EpicAuthError> {
        let response = self.session_request("var", &[("varid", name)]).await?;
        if response.success {
            Ok(response.message.unwrap_or_default())
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "var error".into()),
            ))
        }
    }

    /// Retrieves a user-scoped variable for the authenticated user.
    pub async fn getvar(&self, name: &str) -> Result<String, EpicAuthError> {
        let response = self.session_request("getvar", &[("var", name)]).await?;
        if response.success {
            Ok(response.response.unwrap_or_default())
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "getvar error".into()),
            ))
        }
    }

    /// Creates or updates a user-scoped variable for the authenticated user.
    pub async fn setvar(&self, name: &str, value: &str) -> Result<(), EpicAuthError> {
        let response = self
            .session_request("setvar", &[("varid", name), ("data", value)])
            .await?;
        if response.success {
            Ok(())
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "setvar error".into()),
            ))
        }
    }

    /// Bans the currently authenticated user on the active session.
    pub async fn ban(&self) -> Result<(), EpicAuthError> {
        let response = self.session_request("ban", &[]).await?;
        if response.success {
            Ok(())
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "ban error".into()),
            ))
        }
    }

    /// Downloads a protected binary file by ID from EpicAuth storage.
    pub async fn file(&self, id: &str) -> Result<Vec<u8>, EpicAuthError> {
        let response = self.session_request("file", &[("fileid", id)]).await?;
        if response.success {
            let contents = response.contents.unwrap_or_default();
            Ok(contents.into_bytes())
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "file error".into()),
            ))
        }
    }

    /// Executes a server-configured webhook on the active session.
    pub async fn webhook(&self, options: WebhookOptions) -> Result<String, EpicAuthError> {
        let mut extra = vec![
            ("webid", options.id.as_str()),
            ("params", options.param.as_str()),
        ];
        if let Some(ref body) = options.body {
            extra.push(("body", body.as_str()));
        }
        if let Some(ref conttype) = options.conttype {
            extra.push(("conttype", conttype.as_str()));
        }

        let response = self.session_request("webhook", &extra).await?;
        if response.success {
            Ok(response.response.or(response.message).unwrap_or_default())
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "webhook error".into()),
            ))
        }
    }

    /// Validates that the current session is still active on the EpicAuth server.
    pub async fn check(&self) -> Result<bool, EpicAuthError> {
        let response = self.session_request("check", &[]).await?;
        if response.success {
            Ok(true)
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "check failed".into()),
            ))
        }
    }

    /// Checks whether the current machine's HWID or IP is blacklisted.
    ///
    /// Returns `Ok(false)` when the client is clean, or `Err(EpicAuthError::ApiError(_))`
    /// if the client is blacklisted.
    pub async fn checkblacklist(&self) -> Result<bool, EpicAuthError> {
        let hwid = self.get_hwid();
        let response = self
            .session_request("checkblacklist", &[("hwid", hwid.as_str())])
            .await?;

        // In EpicAuth backend:
        // - If blacklisted: success = true, message = "Client is blacklisted"
        // - If clean: success = false, message = "Client is not blacklisted"
        if response.success {
            let msg = response
                .message
                .unwrap_or_else(|| "Client is blacklisted".to_string());
            return self.fail(EpicAuthError::ApiError(msg));
        }

        Ok(false)
    }

    /// Sends an audit log message to EpicAuth (or configured webhook).
    pub async fn log(&self, message: &str) -> Result<(), EpicAuthError> {
        let pcuser = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "unknown".to_string());

        self.session_request("log", &[("message", message), ("pcuser", pcuser.as_str())])
            .await?;
        Ok(())
    }

    /// Fetches the current number of online users, if available.
    pub async fn fetch_online(&self) -> Result<Option<u64>, EpicAuthError> {
        let response = self.session_request("fetchOnline", &[]).await?;
        if response.success {
            if let Some(val) = response.users {
                if let Some(num) = val.as_u64() {
                    return Ok(Some(num));
                }
                if let Some(s) = val.as_str() {
                    if let Ok(num) = s.parse::<u64>() {
                        return Ok(Some(num));
                    }
                }
                if let Some(arr) = val.as_array() {
                    return Ok(Some(arr.len() as u64));
                }
            }
            Ok(None)
        } else {
            Ok(None)
        }
    }

    /// Fetches and caches application statistics (users, keys, version, panel link).
    pub async fn fetch_stats(&self) -> Result<EpicAuthAppData, EpicAuthError> {
        let response = self.session_request("fetchStats", &[]).await?;
        if response.success {
            if let Some(appinfo) = response.appinfo {
                let data = EpicAuthAppData {
                    num_users: appinfo.num_users,
                    num_keys: appinfo.num_keys,
                    app_ver: appinfo.version,
                    customer_panel: appinfo.customer_panel_link,
                    online_users: appinfo.num_online_users,
                };
                self.write_state().app_data = Some(data.clone());
                return Ok(data);
            }
        }
        self.fail(EpicAuthError::ApiError(
            response
                .message
                .unwrap_or_else(|| "Failed to fetch stats".into()),
        ))
    }

    /// Retrieves chat messages from the specified channel.
    pub async fn chat_get(&self, channel: &str) -> Result<Vec<ChatMessage>, EpicAuthError> {
        let response = self
            .session_request("chatget", &[("channel", channel)])
            .await?;
        if response.success {
            Ok(response.messages.unwrap_or_default())
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "chatget failed".into()),
            ))
        }
    }

    /// Sends a chat message to the specified channel.
    pub async fn chat_send(&self, channel: &str, message: &str) -> Result<bool, EpicAuthError> {
        let response = self
            .session_request("chatsend", &[("channel", channel), ("message", message)])
            .await?;
        Ok(response.success)
    }

    /// Changes the authenticated user's username.
    pub async fn change_username(&self, new_username: &str) -> Result<bool, EpicAuthError> {
        let response = self
            .session_request("changeUsername", &[("newUsername", new_username)])
            .await?;
        if response.success {
            if let Some(ref mut user) = self.write_state().user_data {
                user.username = new_username.to_string();
            }
        }
        Ok(response.success)
    }

    /// Terminates the active session on the server and clears local session state.
    ///
    /// After `logout()` completes, all clones of this [`EpicAuth`] instance become
    /// uninitialized until [`init`](Self::init) is called again.
    pub async fn logout(&self) -> Result<(), EpicAuthError> {
        let _guard = self.inner.lifecycle_lock.lock().await;

        let response = self.session_request("logout", &[]).await?;
        {
            let mut state = self.write_state();
            state.session_id = None;
            state.user_data = None;
            state.initialized = false;
        }

        if response.success {
            Ok(())
        } else {
            self.fail(EpicAuthError::ApiError(
                response.message.unwrap_or_else(|| "logout failed".into()),
            ))
        }
    }

    /// Enables or confirms two-factor authentication for the authenticated user.
    pub async fn enable_2fa(
        &self,
        code: Option<&str>,
    ) -> Result<Option<TwoFactorData>, EpicAuthError> {
        let mut extra = Vec::new();
        if let Some(c) = code {
            extra.push(("code", c));
        }

        let response = self.session_request("2faenable", &extra).await?;
        if response.success {
            Ok(response.two_factor)
        } else {
            self.fail(EpicAuthError::ApiError(
                response
                    .message
                    .unwrap_or_else(|| "2faenable failed".into()),
            ))
        }
    }

    /// Disables two-factor authentication using a valid verification code.
    pub async fn disable_2fa(&self, code: &str) -> Result<(), EpicAuthError> {
        let response = self
            .session_request("2fadisable", &[("code", code)])
            .await?;
        if response.success {
            Ok(())
        } else {
            self.fail(EpicAuthError::ApiError(
                response
                    .message
                    .unwrap_or_else(|| "2fadisable failed".into()),
            ))
        }
    }

    fn read_state(&self) -> RwLockReadGuard<'_, SessionState> {
        self.inner
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, SessionState> {
        self.inner
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn active_session_id(&self) -> Result<String, EpicAuthError> {
        let state = self.read_state();
        if !state.initialized {
            return self.fail(EpicAuthError::NotInitialized);
        }
        match &state.session_id {
            Some(sid) if !sid.is_empty() => Ok(sid.clone()),
            _ => self.fail(EpicAuthError::NotInitialized),
        }
    }

    async fn session_request(
        &self,
        request_type: &str,
        extra_params: &[(&str, &str)],
    ) -> Result<RawApiResponse, EpicAuthError> {
        let session_id = self.active_session_id()?;
        let mut params = HashMap::with_capacity(4 + extra_params.len());
        params.insert("type", request_type);
        params.insert("name", self.inner.name.as_str());
        params.insert("ownerid", self.inner.ownerid.as_str());
        params.insert("sessionid", session_id.as_str());
        for &(key, value) in extra_params {
            params.insert(key, value);
        }

        self.request(request_type, params).await
    }

    fn fail<T>(&self, err: EpicAuthError) -> Result<T, EpicAuthError> {
        if self.inner.exit_on_error {
            eprintln!("{err}");
            std::process::exit(1);
        }
        Err(err)
    }

    fn load_user_data(&self, data: RawUserInfo) -> Result<(), EpicAuthError> {
        let first_sub = data
            .subscriptions
            .first()
            .ok_or(EpicAuthError::MissingSubscriptions)?;

        let first_subscription_name = first_sub.subscription.clone();
        let expiry_num = first_sub.expiry.parse::<i64>().unwrap_or(0);

        let subscriptions = data
            .subscriptions
            .into_iter()
            .map(|s| EpicAuthSubscription {
                subscription: s.subscription,
                key: s.key,
                expiry: s.expiry,
                timeleft: s.timeleft,
                level: s.level,
            })
            .collect();

        self.write_state().user_data = Some(EpicAuthUserData {
            username: data.username,
            ip: data.ip,
            hwid: data.hwid.unwrap_or_else(|| "N/A".to_string()),
            expires: expiry_num,
            createdate: data.createdate,
            lastlogin: data.lastlogin,
            subscription: first_subscription_name,
            subscriptions,
        });

        Ok(())
    }

    async fn request<'a>(
        &self,
        request_type: &str,
        params: HashMap<&'a str, &'a str>,
    ) -> Result<RawApiResponse, EpicAuthError> {
        let response = self
            .inner
            .http_client
            .post(&self.inner.url)
            .form(&params)
            .send()
            .await?;

        let status = response.status();
        let headers = response.headers().clone();
        let raw_body = response.text().await?;

        if raw_body == "EpicAuth_Invalid" {
            return self.fail(EpicAuthError::InvalidApplication);
        }

        if !status.is_success() {
            return self.fail(EpicAuthError::ApiError(format!("HTTP {}", status.as_u16())));
        }

        let parsed: RawApiResponse = serde_json::from_str(&raw_body)?;

        let excluded = ["file", "log", "2faenable", "2fadisable"];
        if !excluded.contains(&request_type) {
            let sig_header = headers
                .get("x-signature-ed25519")
                .and_then(|h| h.to_str().ok());
            let time_header = headers
                .get("x-signature-timestamp")
                .and_then(|h| h.to_str().ok());

            match (sig_header, time_header) {
                (Some(signature), Some(timestamp_str)) => {
                    if let Ok(server_timestamp) = timestamp_str.parse::<i64>() {
                        let current_timestamp = Utc::now().timestamp();
                        let diff = (server_timestamp - current_timestamp).abs();
                        if diff > 25 {
                            return self.fail(EpicAuthError::ClockDesync { diff });
                        }
                    }

                    let message = format!("{}{}", timestamp_str, raw_body);
                    let valid =
                        verify_signature(&self.inner.public_key, signature, message.as_bytes())?;
                    if !valid {
                        return self.fail(EpicAuthError::SignatureVerificationFailed);
                    }
                }
                _ => {
                    return self.fail(EpicAuthError::MissingSignatureHeaders);
                }
            }
        }

        if self.inner.logging_enabled {
            log_event(&raw_body);
        }

        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_send_sync_clone() {
        fn assert_traits<T: Send + Sync + Clone>() {}
        assert_traits::<EpicAuth>();
    }

    #[test]
    fn test_builder_validation() {
        let err = EpicAuth::builder().name("").ownerid("").version("").build();
        assert!(err.is_err());

        let client = EpicAuth::builder()
            .name("TestApp")
            .ownerid("TestOwner")
            .version("1.0.0")
            .build();
        assert!(client.is_ok());
        let client = client.unwrap();
        assert_eq!(client.name(), "TestApp");
        assert_eq!(client.ownerid(), "TestOwner");
        assert_eq!(client.version(), "1.0.0");
        assert!(!client.is_initialized());
        assert!(!client.is_authenticated());
    }

    #[test]
    fn test_uninitialized_check() {
        let client = EpicAuth::builder()
            .name("TestApp")
            .ownerid("TestOwner")
            .version("1.0.0")
            .build()
            .unwrap();

        assert!(matches!(
            client.check_init(),
            Err(EpicAuthError::NotInitialized)
        ));
    }

    #[test]
    fn test_debug_does_not_leak_session_id() {
        let client = EpicAuth::builder()
            .name("TestApp")
            .ownerid("TestOwner")
            .version("1.0.0")
            .build()
            .unwrap();

        {
            let mut state = client.write_state();
            state.session_id = Some("super_secret_session_token".to_string());
            state.initialized = true;
        }

        let debug_str = format!("{client:?}");
        assert!(!debug_str.contains("super_secret_session_token"));
        assert!(debug_str.contains("initialized: true"));
    }

    #[test]
    fn test_load_user_data_shared_across_clones() {
        let client = EpicAuth::builder()
            .name("TestApp")
            .ownerid("TestOwner")
            .version("1.0.0")
            .build()
            .unwrap();
        let clone = client.clone();

        let raw_user = RawUserInfo {
            username: "testuser".to_string(),
            subscriptions: vec![crate::types::responses::RawSubscriptionInfo {
                subscription: "default".to_string(),
                key: "TEST-KEY".to_string(),
                expiry: "1735689600".to_string(),
                timeleft: 86400,
                level: "1".to_string(),
            }],
            ip: "127.0.0.1".to_string(),
            hwid: Some("HWID-12345".to_string()),
            createdate: 1700000000,
            lastlogin: 1700000000,
        };

        client.load_user_data(raw_user).unwrap();
        assert!(clone.is_authenticated());
        let u = clone.user_data().unwrap();
        assert_eq!(u.username, "testuser");
        assert_eq!(u.hwid, "HWID-12345");
        assert_eq!(u.subscription, "default");
        assert_eq!(u.expires, 1735689600);
    }
}

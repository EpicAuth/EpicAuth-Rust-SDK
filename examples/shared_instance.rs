use epicauth::{EpicAuth, LicenseOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Create and initialize EpicAuth ONCE during application startup.
    let app = EpicAuth::builder()
        .name("YourApplication")
        .ownerid("YourOwnerId")
        .version("1.0.0")
        .build()?;

    println!("Initializing session...");
    app.init().await?;

    // Authenticate (e.g., with a license key).
    let license_key = "XXXX-XXXX-XXXX-XXXX";
    println!("Authenticating license key...");
    app.license(LicenseOptions::new(license_key)).await?;

    // 2. Clone the EpicAuth handle freely to share the SAME session across
    // asynchronous tasks, threads, or UI handlers — no Arc<Mutex<...>> needed!
    let worker_client = app.clone();
    let worker_handle = tokio::spawn(async move {
        println!("[Worker Task] Checking active session...");
        match worker_client.check().await {
            Ok(true) => println!("[Worker Task] Session is valid!"),
            Ok(false) => eprintln!("[Worker Task] Session is invalid!"),
            Err(err) => eprintln!("[Worker Task] Check error: {err}"),
        }
    });

    // 3. Concurrently access cached user data and API methods on the main task.
    if let Some(user) = app.user_data() {
        println!("[Main Thread] Active User: {}", user.username);
        println!("[Main Thread] Subscription: {}", user.subscription);
    }

    worker_handle.await?;
    println!("Completed successfully.");

    Ok(())
}

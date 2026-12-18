#[cfg(windows)]
mod app;
#[cfg(windows)]
mod sam;
#[cfg(windows)]
mod state;
#[cfg(windows)]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(e) = app::run().await {
        eprintln!("lab-rdp-host: {e}");
        std::process::exit(1)
    }
}
#[cfg(not(windows))]
fn main() {
    eprintln!("lab-rdp-host requires a Windows member server or workstation");
    std::process::exit(1)
}

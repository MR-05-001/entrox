mod assets;
mod auth;
mod engine;
mod run;
mod server;

use std::io::{self, IsTerminal};
use std::net::Ipv4Addr;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Print the local address for manual launch.
    #[arg(long)]
    no_open: bool,

    /// Put the one-time code in the launch link or enter it by hand.
    #[arg(long, value_enum, default_value_t = AuthMode::Link)]
    auth_mode: AuthMode,

    /// Allow this browser host:port and its matching HTTP origin for an SSH forward.
    #[arg(long, value_name = "HOST:PORT")]
    allowed_host: Vec<String>,

    /// Acknowledge plain HTTP exposure when allowing a non-loopback browser host.
    #[arg(long, requires = "allowed_host")]
    allow_plain_http_exposure: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum AuthMode {
    Link,
    Prompt,
}

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = start(Args::parse()).await {
        eprintln!("entrox-ui: {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn start(args: Args) -> io::Result<()> {
    if matches!(args.auth_mode, AuthMode::Prompt) && !io::stderr().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--auth-mode prompt requires an interactive terminal for the one-time code",
        ));
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let (state, nonce) =
        server::AppState::new(port, &args.allowed_host, args.allow_plain_http_exposure)?;
    let origin = format!("http://127.0.0.1:{port}");
    announce(&args, &origin, &nonce);
    drop(nonce);
    server::serve(listener, state).await
}

fn announce(args: &Args, origin: &str, nonce: &str) {
    if matches!(args.auth_mode, AuthMode::Prompt) {
        eprintln!("Enter this one-time code in the workbench: {nonce}");
        if args.no_open || open::that_detached(origin).is_err() {
            println!("{origin}");
        }
    } else {
        let url = Zeroizing::new(format!("{origin}/#init={nonce}"));
        if args.no_open || open::that_detached(url.as_str()).is_err() {
            println!("{}", url.as_str());
        }
    }
}

use std::env;
use std::path::PathBuf;

pub(crate) struct CliOptions {
    pub(crate) receive: bool,
    pub(crate) files: Vec<PathBuf>,
    pub(crate) alias: String,
    pub(crate) port: u16,
    pub(crate) pin: Option<String>,
    pub(crate) wait_seconds: u64,
    pub(crate) target: Option<String>,
    pub(crate) target_protocol: String,
}

pub(crate) fn parse_args(args: Vec<String>) -> Result<CliOptions, String> {
    let mut receive = false;
    let mut files = Vec::new();
    let mut alias = env::var("USER").unwrap_or_else(|_| "send".to_string());
    let mut port = 53317u16;
    let mut pin = None;
    let mut wait_seconds = 5u64;
    let mut target = None;
    let mut target_protocol = "http".to_string();
    let mut index = 0;
    let mut positional_only = false;

    while index < args.len() {
        let argument = &args[index];
        if positional_only {
            files.push(PathBuf::from(argument));
        } else {
            match argument.as_str() {
                "-h" | "--help" => {
                    print_usage();
                    std::process::exit(0);
                }
                "-r" | "--receive" => receive = true,
                "--" => positional_only = true,
                "--alias" | "--port" | "--pin" | "--wait" | "--target" | "--protocol" => {
                    index += 1;
                    let value = args
                        .get(index)
                        .ok_or_else(|| format!("{argument} requires a value"))?;
                    match argument.as_str() {
                        "--alias" => alias = value.clone(),
                        "--pin" => pin = Some(value.clone()),
                        "--port" => {
                            port = value
                                .parse()
                                .map_err(|_| "--port must be a number from 1 to 65535")?;
                            if port == 0 {
                                return Err("--port must be from 1 to 65535".to_string());
                            }
                        }
                        "--wait" => {
                            wait_seconds = value
                                .parse()
                                .map_err(|_| "--wait must be a number from 1 to 120")?;
                            if !(1..=120).contains(&wait_seconds) {
                                return Err("--wait must be from 1 to 120".to_string());
                            }
                        }
                        "--target" => target = Some(value.clone()),
                        "--protocol" => {
                            if !matches!(value.as_str(), "http" | "https") {
                                return Err("--protocol must be http or https".to_string());
                            }
                            target_protocol = value.clone();
                        }
                        _ => unreachable!(),
                    }
                }
                value if value.starts_with('-') => {
                    return Err(format!("unknown option: {value}\n\n{}", usage()));
                }
                _ => files.push(PathBuf::from(argument)),
            }
        }
        index += 1;
    }

    if receive && !files.is_empty() {
        return Err("receive mode does not take file arguments".to_string());
    }
    if receive && target.is_some() {
        return Err("--target cannot be used with receive mode".to_string());
    }
    if !receive && files.is_empty() {
        return Err(usage().to_string());
    }
    if alias.trim().is_empty() {
        return Err("--alias cannot be empty".to_string());
    }
    Ok(CliOptions {
        receive,
        files,
        alias,
        port,
        pin,
        wait_seconds,
        target,
        target_protocol,
    })
}

fn usage() -> &'static str {
    "Usage:\n  send [--target HOST:PORT] [--protocol http|https] [--alias NAME] [--port PORT] [--pin PIN] [--wait SECONDS] FILE...\n  send --receive [--alias NAME] [--port PORT]\n  send -r"
}

fn print_usage() {
    println!("{}", usage());
    println!(
        "\nOptions:\n  --target HOST:PORT  Send directly to a known device without discovery\n  --protocol http|https Protocol used by --target (default: http)\n  --alias NAME        Name shown to nearby LocalSend devices\n  --port PORT         Local HTTP and multicast UDP port (default: 53317)\n  --pin PIN           PIN required by the receiving device\n  --wait SECONDS      Discovery time (default: 5)\n  -r, --receive       Receive files into the current directory"
    );
}

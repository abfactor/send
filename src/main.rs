use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::net::ToSocketAddrs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mime_guess::from_path;
use native_tls::TlsAcceptor;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

mod cli;
mod http;
mod tls;

use cli::{CliOptions, parse_args};
use http::{
    HttpRequest, ReadWrite, copy_chunked_body, encode_query_component, http_request, parse_query,
    read_request_body, read_request_head, response_body_suffix, split_target, write_response,
};
use tls::LocalTlsIdentity;

const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);
const PRESENCE_INTERVAL: Duration = Duration::from_secs(1);
const PROTOCOL_VERSION: &str = "2.0";
const API_PREFIX: &str = "/api/localsend/v2";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceInfo {
    alias: String,
    version: String,
    #[serde(default)]
    device_model: Option<String>,
    #[serde(default)]
    device_type: Option<String>,
    fingerprint: String,
    port: u16,
    protocol: String,
    #[serde(default)]
    download: bool,
}

impl DeviceInfo {
    fn new(alias: String, port: u16, fingerprint: String) -> Self {
        Self {
            alias,
            version: PROTOCOL_VERSION.to_string(),
            device_model: None,
            device_type: Some("headless".to_string()),
            fingerprint,
            port,
            protocol: "http".to_string(),
            download: false,
        }
    }
}

#[derive(Clone, Debug)]
struct Peer {
    info: DeviceInfo,
    address: SocketAddr,
}

struct PeerDirectory {
    own_info: DeviceInfo,
    peers: Mutex<HashMap<SocketAddr, Peer>>,
}

impl PeerDirectory {
    fn new(own_info: DeviceInfo) -> Self {
        Self {
            own_info,
            peers: Mutex::new(HashMap::new()),
        }
    }

    fn add(&self, info: DeviceInfo, ip: IpAddr) {
        if info.fingerprint == self.own_info.fingerprint || info.port == 0 {
            return;
        }
        let address = SocketAddr::new(ip, info.port);
        self.peers
            .lock()
            .expect("peer directory poisoned")
            .insert(address, Peer { info, address });
    }

    fn list(&self) -> Vec<Peer> {
        let mut peers: Vec<_> = self
            .peers
            .lock()
            .expect("peer directory poisoned")
            .values()
            .cloned()
            .collect();
        peers.sort_by(|a, b| {
            a.info
                .alias
                .to_lowercase()
                .cmp(&b.info.alias.to_lowercase())
                .then_with(|| a.address.cmp(&b.address))
        });
        peers
    }
}

struct ReceiveFile {
    token: String,
    destination: PathBuf,
    size: u64,
    state: UploadState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UploadState {
    Pending,
    InProgress,
    Done,
}

struct ReceiveSession {
    sender_ip: IpAddr,
    files: HashMap<String, ReceiveFile>,
}

struct Receiver {
    directory: Arc<PeerDirectory>,
    sessions: Mutex<HashMap<String, ReceiveSession>>,
    prompt: Mutex<()>,
}

#[derive(Clone)]
enum ServerMode {
    Discovery(Arc<PeerDirectory>),
    Receive(Arc<Receiver>),
}

struct DiscoveryServer {
    running: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
}

impl DiscoveryServer {
    fn start(
        info: DeviceInfo,
        mode: ServerMode,
        tls_acceptor: Option<TlsAcceptor>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", info.port))?;
        listener.set_nonblocking(true)?;
        let directory = match &mode {
            ServerMode::Discovery(directory) => Arc::clone(directory),
            ServerMode::Receive(receiver) => Arc::clone(&receiver.directory),
        };
        let running = Arc::new(AtomicBool::new(true));
        let mut workers = Vec::new();

        {
            let running = Arc::clone(&running);
            let tls_acceptor = tls_acceptor.clone();
            workers.push(thread::spawn(move || {
                while running.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let mode = mode.clone();
                            let tls_acceptor = tls_acceptor.clone();
                            thread::spawn(move || {
                                // Accepted sockets may inherit the listener's nonblocking mode.
                                if let Err(error) = stream.set_nonblocking(false) {
                                    eprintln!("cannot configure accepted connection: {error}");
                                    return;
                                }
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
                                let source_ip = match stream.peer_addr() {
                                    Ok(address) => address.ip(),
                                    Err(error) => {
                                        eprintln!("cannot read peer address: {error}");
                                        return;
                                    }
                                };
                                let stream: Box<dyn ReadWrite> = match tls_acceptor {
                                    Some(acceptor) => match acceptor.accept(stream) {
                                        Ok(stream) => Box::new(stream),
                                        Err(_) => return,
                                    },
                                    None => Box::new(stream),
                                };
                                let _ = handle_connection(stream, source_ip, &mode);
                            });
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(25));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(100)),
                    }
                }
            }));
        }

        match UdpSocket::bind(("0.0.0.0", info.port)) {
            Ok(socket) => {
                if let Err(error) =
                    socket.join_multicast_v4(&MULTICAST_GROUP, &Ipv4Addr::UNSPECIFIED)
                {
                    eprintln!("warning: multicast listening unavailable: {error}");
                } else {
                    let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
                    let running = Arc::clone(&running);
                    let directory = Arc::clone(&directory);
                    let own_info = info.clone();
                    workers.push(thread::spawn(move || {
                        let mut buffer = [0u8; 16 * 1024];
                        while running.load(Ordering::Relaxed) {
                            match socket.recv_from(&mut buffer) {
                                Ok((length, source)) => {
                                    let parsed = serde_json::from_slice::<Value>(&buffer[..length]);
                                    let Ok(value) = parsed else { continue };
                                    let announce = value.get("announce").and_then(Value::as_bool);
                                    let Ok(peer) = serde_json::from_value::<DeviceInfo>(value)
                                    else {
                                        continue;
                                    };
                                    directory.add(peer, source.ip());
                                    if announce == Some(true) {
                                        let mut response =
                                            serde_json::to_value(&own_info).unwrap_or_default();
                                        response["announce"] = json!(false);
                                        if let Ok(bytes) = serde_json::to_vec(&response) {
                                            let _ = socket.send_to(&bytes, source);
                                        }
                                    }
                                }
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                    ) => {}
                                Err(_) => thread::sleep(Duration::from_millis(100)),
                            }
                        }
                    }));
                }
            }
            Err(error) => {
                eprintln!("warning: UDP discovery listener unavailable: {error}");
            }
        }

        Ok(Self { running, workers })
    }
}

impl Drop for DiscoveryServer {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("send: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let options = parse_args(env::args().skip(1).collect())?;
    let identity = LocalTlsIdentity::new()?;
    let mut info = DeviceInfo::new(
        options.alias.clone(),
        options.port,
        identity.fingerprint.clone(),
    );

    if options.receive {
        info.protocol = "https".to_string();
        receive_mode(info, identity.acceptor.clone()).map_err(|error| error.to_string())
    } else {
        send_mode(options, info, &identity)
    }
}

fn send_mode(
    options: CliOptions,
    info: DeviceInfo,
    identity: &LocalTlsIdentity,
) -> Result<(), String> {
    let paths = validate_files(&options.files)?;
    let directory = Arc::new(PeerDirectory::new(info.clone()));
    let _server = if options.target.is_none() {
        Some(
            DiscoveryServer::start(
                info.clone(),
                ServerMode::Discovery(Arc::clone(&directory)),
                None,
            )
            .map_err(|error| {
                format!(
                    "cannot listen on port {}: {error}; try --port with another available port",
                    info.port
                )
            })?,
        )
    } else {
        None
    };

    if let Some(target) = &options.target {
        let address = resolve_target(target, info.port)?;
        let peer = Peer {
            info: DeviceInfo {
                alias: address.to_string(),
                version: PROTOCOL_VERSION.to_string(),
                device_model: None,
                device_type: Some("device".to_string()),
                fingerprint: String::new(),
                port: address.port(),
                protocol: options.target_protocol.clone(),
                download: false,
            },
            address,
        };
        println!("Preparing transfer to {}...", peer.address);
        return send_files(&peer, &info, &paths, options.pin.as_deref(), identity);
    }

    let announcement_socket = UdpSocket::bind(("0.0.0.0", 0))
        .map_err(|error| format!("cannot open UDP discovery socket: {error}"))?;
    announcement_socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|error| error.to_string())?;
    announcement_socket
        .set_multicast_ttl_v4(1)
        .map_err(|error| error.to_string())?;
    let multicast = multicast_addr(info.port);

    println!("Searching for LocalSend devices...");
    let deadline = Instant::now() + Duration::from_secs(options.wait_seconds);
    let mut next_announcement = Instant::now();
    let mut buffer = [0u8; 16 * 1024];
    while Instant::now() < deadline {
        if Instant::now() >= next_announcement {
            let mut announcement = serde_json::to_value(&info).map_err(|e| e.to_string())?;
            announcement["announce"] = json!(true);
            announcement_socket
                .send_to(
                    &serde_json::to_vec(&announcement).map_err(|e| e.to_string())?,
                    multicast,
                )
                .map_err(|error| format!("multicast announcement failed: {error}"))?;
            next_announcement = Instant::now() + Duration::from_secs(1);
        }
        match announcement_socket.recv_from(&mut buffer) {
            Ok((length, source)) => {
                if let Ok(value) = serde_json::from_slice::<Value>(&buffer[..length]) {
                    if let Ok(peer) = serde_json::from_value::<DeviceInfo>(value) {
                        directory.add(peer, source.ip());
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(format!("discovery receive failed: {error}")),
        }
    }

    let peers = directory.list();
    if peers.is_empty() {
        return Err(
            "no LocalSend devices found; check that both devices are on the same network and try a longer --wait"
                .to_string(),
        );
    }
    for (index, peer) in peers.iter().enumerate() {
        println!(
            "  {}. {} ({}, {})",
            index + 1,
            peer.info.alias,
            peer.address,
            peer.info.device_type.as_deref().unwrap_or("device")
        );
    }
    let peer = if peers.len() == 1 {
        peers.into_iter().next().expect("one peer")
    } else {
        print!("Choose a device [1-{}]: ", peers.len());
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut choice = String::new();
        io::stdin()
            .read_line(&mut choice)
            .map_err(|e| e.to_string())?;
        let selected: usize = choice
            .trim()
            .parse()
            .map_err(|_| "invalid device selection".to_string())?;
        peers
            .get(selected.checked_sub(1).ok_or("invalid device selection")?)
            .cloned()
            .ok_or_else(|| "device selection is out of range".to_string())?
    };

    println!("Preparing transfer to {}...", peer.info.alias);
    send_files(&peer, &info, &paths, options.pin.as_deref(), identity)
}

fn validate_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut validated = Vec::with_capacity(paths.len());
    for path in paths {
        let metadata = fs::metadata(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if !metadata.is_file() {
            return Err(format!("not a regular file: {}", path.display()));
        }
        if path.file_name().is_none() {
            return Err(format!("invalid file path: {}", path.display()));
        }
        validated.push(path.clone());
    }
    Ok(validated)
}

fn resolve_target(target: &str, default_port: u16) -> Result<SocketAddr, String> {
    let address = if target.parse::<SocketAddr>().is_ok() {
        target.to_string()
    } else {
        format!("{target}:{default_port}")
    };
    address
        .to_socket_addrs()
        .map_err(|error| format!("invalid target {target}: {error}"))?
        .next()
        .ok_or_else(|| format!("target {target} resolved to no addresses"))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OutgoingFile {
    id: String,
    file_name: String,
    size: u64,
    file_type: String,
}

fn send_files(
    peer: &Peer,
    own_info: &DeviceInfo,
    paths: &[PathBuf],
    pin: Option<&str>,
    identity: &LocalTlsIdentity,
) -> Result<(), String> {
    let mut files = serde_json::Map::new();
    let mut source_files = Vec::new();
    for path in paths {
        let id = Uuid::new_v4().to_string();
        let metadata = fs::metadata(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let file_name = path
            .file_name()
            .ok_or_else(|| format!("invalid file path: {}", path.display()))?
            .to_string_lossy()
            .into_owned();
        let file_type = from_path(path)
            .first()
            .map(|mime| mime.to_string())
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let outgoing = OutgoingFile {
            id: id.clone(),
            file_name,
            size: metadata.len(),
            file_type,
        };
        files.insert(
            id.clone(),
            serde_json::to_value(outgoing).map_err(|e| e.to_string())?,
        );
        source_files.push((id, path.clone(), metadata.len()));
    }
    let body = serde_json::to_vec(&json!({
        "info": own_info,
        "files": files,
    }))
    .map_err(|error| error.to_string())?;
    let pin_query = pin
        .map(|pin| format!("?pin={}", encode_query_component(pin)))
        .unwrap_or_default();
    let prepare_path = format!("{API_PREFIX}/prepare-upload{pin_query}");
    let response = http_request(
        peer.address,
        &peer.info.protocol,
        "POST",
        &prepare_path,
        Some("application/json; charset=utf-8"),
        body.len() as u64,
        identity,
        |writer| writer.write_all(&body),
    )
    .map_err(|error| format!("prepare-upload failed: {error}"))?;
    if response.status == 204 {
        println!("Receiver reports that no file transfer is needed.");
        return Ok(());
    }
    if !(200..300).contains(&response.status) {
        return Err(format!(
            "receiver rejected the transfer: HTTP {} {}{}",
            response.status,
            response.reason,
            response_body_suffix(&response.body)
        ));
    }

    let prepared: Value = serde_json::from_slice(&response.body)
        .map_err(|error| format!("invalid prepare-upload response: {error}"))?;
    let session_id = prepared
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| "prepare-upload response is missing sessionId".to_string())?;
    let tokens = prepared
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| "prepare-upload response is missing files".to_string())?;

    for (file_id, path, prepared_size) in &source_files {
        let Some(token) = tokens.get(file_id).and_then(Value::as_str) else {
            println!(
                "Receiver did not accept {}",
                path.file_name().unwrap().to_string_lossy()
            );
            continue;
        };
        let metadata = fs::metadata(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if metadata.len() != *prepared_size {
            cancel_upload(peer, session_id, identity);
            return Err(format!(
                "{} changed during transfer preparation",
                path.display()
            ));
        }
        let file_name = path.file_name().unwrap().to_string_lossy();
        let query = format!(
            "sessionId={}&fileId={}&token={}",
            encode_query_component(session_id),
            encode_query_component(file_id),
            encode_query_component(token)
        );
        let upload_path = format!("{API_PREFIX}/upload?{query}");
        let upload = http_request(
            peer.address,
            &peer.info.protocol,
            "POST",
            &upload_path,
            Some("application/octet-stream"),
            *prepared_size,
            identity,
            |writer| {
                let file = File::open(path)?;
                let copied = io::copy(&mut file.take(*prepared_size), writer)?;
                if copied != *prepared_size {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "file changed while being sent",
                    ));
                }
                Ok(())
            },
        )
        .map_err(|error| format!("upload of {file_name} failed: {error}"))?;
        if !(200..300).contains(&upload.status) {
            cancel_upload(peer, session_id, identity);
            return Err(format!(
                "upload of {file_name} failed: HTTP {} {}{}",
                upload.status,
                upload.reason,
                response_body_suffix(&upload.body)
            ));
        }
        println!("Sent {} ({} bytes)", file_name, metadata.len());
    }
    Ok(())
}

fn cancel_upload(peer: &Peer, session_id: &str, identity: &LocalTlsIdentity) {
    let cancel_path = format!(
        "{API_PREFIX}/cancel?sessionId={}",
        encode_query_component(session_id)
    );
    let _ = http_request(
        peer.address,
        &peer.info.protocol,
        "POST",
        &cancel_path,
        None,
        0,
        identity,
        |_| Ok(()),
    );
}

fn receive_mode(info: DeviceInfo, tls_acceptor: TlsAcceptor) -> io::Result<()> {
    let directory = Arc::new(PeerDirectory::new(info.clone()));
    let receiver = Arc::new(Receiver {
        directory: Arc::clone(&directory),
        sessions: Mutex::new(HashMap::new()),
        prompt: Mutex::new(()),
    });
    let _server = DiscoveryServer::start(
        info.clone(),
        ServerMode::Receive(receiver),
        Some(tls_acceptor),
    )?;
    let announcement_socket = UdpSocket::bind(("0.0.0.0", 0))?;
    let multicast = multicast_addr(info.port);
    let mut announcement = serde_json::to_value(&info).expect("device info serializes");
    announcement["announce"] = json!(true);
    let announcement = serde_json::to_vec(&announcement).expect("announcement serializes");
    announcement_socket.set_multicast_ttl_v4(1)?;

    println!(
        "Receiving LocalSend files as '{}' over HTTPS on port {}. Broadcasting presence every {}s. Press Ctrl-C to stop.",
        info.alias,
        info.port,
        PRESENCE_INTERVAL.as_secs()
    );
    let mut last_broadcast_error = None;
    loop {
        match announcement_socket.send_to(&announcement, multicast) {
            Ok(_) => last_broadcast_error = None,
            Err(error) => {
                if last_broadcast_error != Some(error.kind()) {
                    eprintln!("warning: multicast presence broadcast failed: {error}");
                    last_broadcast_error = Some(error.kind());
                }
            }
        }
        thread::sleep(PRESENCE_INTERVAL);
    }
}

fn multicast_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(MULTICAST_GROUP), port)
}

fn handle_connection(
    stream: Box<dyn ReadWrite>,
    source_ip: IpAddr,
    mode: &ServerMode,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let request = match read_request_head(&mut reader) {
        Ok(request) => request,
        Err(error) => {
            let _ = write_response(reader.get_mut(), 400, "Bad Request", &[], b"");
            return Err(error);
        }
    };
    let (path, query) = split_target(&request.target);

    if request.method == "POST" && path == format!("{API_PREFIX}/register") {
        let body = match read_request_body(&mut reader, &request, 1024 * 1024) {
            Ok(body) => body,
            Err(_) => {
                return write_response(reader.get_mut(), 400, "Bad Request", &[], b"Invalid body");
            }
        };
        let info: DeviceInfo = match serde_json::from_slice(&body) {
            Ok(info) => info,
            Err(_) => {
                return write_response(reader.get_mut(), 400, "Bad Request", &[], b"Invalid body");
            }
        };
        let directory = match mode {
            ServerMode::Discovery(directory) => directory,
            ServerMode::Receive(receiver) => &receiver.directory,
        };
        directory.add(info, source_ip);
        let body = serde_json::to_vec(&directory.own_info).unwrap_or_default();
        return write_response(
            reader.get_mut(),
            200,
            "OK",
            &[("Content-Type", "application/json")],
            &body,
        );
    }

    match mode {
        ServerMode::Discovery(_) => write_response(reader.get_mut(), 404, "Not Found", &[], b""),
        ServerMode::Receive(receiver) => {
            if request.method == "GET" && path == format!("{API_PREFIX}/info") {
                let body = serde_json::to_vec(&receiver.directory.own_info).unwrap_or_default();
                write_response(
                    reader.get_mut(),
                    200,
                    "OK",
                    &[("Content-Type", "application/json")],
                    &body,
                )
            } else if request.method == "POST" && path == format!("{API_PREFIX}/prepare-upload") {
                prepare_upload(&mut reader, receiver, source_ip, &request)
            } else if request.method == "POST" && path == format!("{API_PREFIX}/upload") {
                receive_upload(&mut reader, receiver, source_ip, &query, &request)
            } else if request.method == "POST" && path == format!("{API_PREFIX}/cancel") {
                let params = parse_query(&query);
                if let Some(session_id) = params.get("sessionId") {
                    receiver
                        .sessions
                        .lock()
                        .expect("receive sessions poisoned")
                        .remove(session_id);
                }
                write_response(reader.get_mut(), 204, "No Content", &[], b"")
            } else {
                write_response(reader.get_mut(), 404, "Not Found", &[], b"")
            }
        }
    }
}

fn prepare_upload<R: Read + Write>(
    reader: &mut BufReader<R>,
    receiver: &Receiver,
    source_ip: IpAddr,
    request: &HttpRequest,
) -> io::Result<()> {
    let body = match read_request_body(reader, request, 8 * 1024 * 1024) {
        Ok(body) => body,
        Err(_) => {
            return write_response(reader.get_mut(), 400, "Bad Request", &[], b"Invalid body");
        }
    };
    let document: Value = match serde_json::from_slice(&body) {
        Ok(document) => document,
        Err(_) => {
            return write_response(reader.get_mut(), 400, "Bad Request", &[], b"Invalid body");
        }
    };
    let remote_info: DeviceInfo =
        match serde_json::from_value(document.get("info").cloned().unwrap_or(Value::Null)) {
            Ok(info) => info,
            Err(_) => {
                return write_response(reader.get_mut(), 400, "Bad Request", &[], b"Invalid info");
            }
        };
    let files: HashMap<String, IncomingFile> =
        match serde_json::from_value(document.get("files").cloned().unwrap_or(Value::Null)) {
            Ok(files) => files,
            Err(_) => {
                return write_response(reader.get_mut(), 400, "Bad Request", &[], b"Invalid files");
            }
        };
    if files.is_empty() {
        return write_response(reader.get_mut(), 204, "No Content", &[], b"");
    }

    let mut listed: Vec<_> = files.iter().collect();
    listed.sort_by(|a, b| a.1.file_name.cmp(&b.1.file_name));
    println!("\nIncoming transfer from {}:", remote_info.alias);
    for (_, file) in &listed {
        println!("  {} ({} bytes)", file.file_name, file.size);
    }
    let accepted = {
        let _prompt = receiver.prompt.lock().expect("receive prompt poisoned");
        print!(
            "Accept and save in {}? [Y/n] ",
            env::current_dir()?.display()
        );
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        accepts_transfer(&answer)
    };
    if !accepted {
        eprintln!("Rejected incoming transfer from {}", remote_info.alias);
        return write_response(reader.get_mut(), 403, "Forbidden", &[], b"Rejected");
    }

    let current_dir = env::current_dir()?;
    let mut reserved = HashSet::new();
    let mut session_files = HashMap::new();
    let mut tokens = serde_json::Map::new();
    for (file_id, metadata) in files {
        let name = safe_file_name(&metadata.file_name);
        let destination = available_destination(&current_dir, &name, &mut reserved);
        let token = Uuid::new_v4().to_string();
        tokens.insert(file_id.clone(), json!(token));
        session_files.insert(
            file_id,
            ReceiveFile {
                token,
                destination,
                size: metadata.size,
                state: UploadState::Pending,
            },
        );
    }
    let session_id = Uuid::new_v4().to_string();
    receiver
        .sessions
        .lock()
        .expect("receive sessions poisoned")
        .insert(
            session_id.clone(),
            ReceiveSession {
                sender_ip: source_ip,
                files: session_files,
            },
        );
    let body = serde_json::to_vec(&json!({
        "sessionId": session_id,
        "files": tokens,
    }))
    .unwrap_or_default();
    write_response(
        reader.get_mut(),
        200,
        "OK",
        &[("Content-Type", "application/json")],
        &body,
    )
}

fn accepts_transfer(answer: &str) -> bool {
    !matches!(answer.trim().to_ascii_lowercase().as_str(), "n" | "no")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IncomingFile {
    #[serde(default)]
    file_name: String,
    size: u64,
}

fn receive_upload<R: Read + Write>(
    reader: &mut BufReader<R>,
    receiver: &Receiver,
    source_ip: IpAddr,
    query: &str,
    request: &HttpRequest,
) -> io::Result<()> {
    let params = parse_query(query);
    let (Some(session_id), Some(file_id), Some(token)) = (
        params.get("sessionId"),
        params.get("fileId"),
        params.get("token"),
    ) else {
        return write_response(
            reader.get_mut(),
            400,
            "Bad Request",
            &[],
            b"Missing parameters",
        );
    };
    let chunked = match (request.content_length, request.transfer_encoding.as_deref()) {
        (Some(_), Some(_)) => {
            return write_response(
                reader.get_mut(),
                400,
                "Bad Request",
                &[],
                b"Conflicting body framing",
            );
        }
        (None, Some(encoding)) if encoding.eq_ignore_ascii_case("chunked") => true,
        (None, Some(_)) => {
            return write_response(
                reader.get_mut(),
                400,
                "Bad Request",
                &[],
                b"Unsupported Transfer-Encoding",
            );
        }
        (None, None) => {
            return write_response(
                reader.get_mut(),
                411,
                "Length Required",
                &[],
                b"Content-Length or chunked Transfer-Encoding required",
            );
        }
        (Some(_), None) => false,
    };
    let (destination, expected_size) = {
        let mut sessions = receiver.sessions.lock().expect("receive sessions poisoned");
        let Some(session) = sessions.get_mut(session_id) else {
            eprintln!("Rejected upload from {source_ip}: unknown session");
            return write_response(reader.get_mut(), 403, "Forbidden", &[], b"Invalid session");
        };
        if session.sender_ip != source_ip {
            eprintln!(
                "Rejected upload from {source_ip}: session belongs to {}",
                session.sender_ip
            );
            return write_response(
                reader.get_mut(),
                403,
                "Forbidden",
                &[],
                b"Invalid IP address",
            );
        }
        let Some(file) = session.files.get_mut(file_id) else {
            eprintln!("Rejected upload from {source_ip}: unknown file ID");
            return write_response(reader.get_mut(), 403, "Forbidden", &[], b"Invalid file");
        };
        if &file.token != token {
            eprintln!("Rejected upload from {source_ip}: invalid file token");
            return write_response(reader.get_mut(), 403, "Forbidden", &[], b"Invalid token");
        }
        if file.state != UploadState::Pending {
            eprintln!("Rejected upload from {source_ip}: file is not pending");
            return write_response(reader.get_mut(), 403, "Forbidden", &[], b"Invalid token");
        }
        if let Some(content_length) = request.content_length {
            if content_length != file.size {
                return write_response(
                    reader.get_mut(),
                    400,
                    "Bad Request",
                    &[],
                    b"Unexpected file size",
                );
            }
        }
        file.state = UploadState::InProgress;
        (file.destination.clone(), file.size)
    };

    let mut output = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&destination)
    {
        Ok(file) => file,
        Err(error) => {
            reset_upload_state(receiver, session_id, file_id);
            return write_response(
                reader.get_mut(),
                409,
                "Conflict",
                &[],
                error.to_string().as_bytes(),
            );
        }
    };
    let copied = if chunked {
        copy_chunked_body(reader, &mut output, expected_size)
    } else {
        io::copy(&mut (&mut *reader).take(expected_size), &mut output)
    };
    match copied {
        Ok(length) if length == expected_size => {
            {
                let mut sessions = receiver.sessions.lock().expect("receive sessions poisoned");
                if let Some(session) = sessions.get_mut(session_id) {
                    if let Some(file) = session.files.get_mut(file_id) {
                        file.state = UploadState::Done;
                    }
                    if session
                        .files
                        .values()
                        .all(|file| file.state == UploadState::Done)
                    {
                        sessions.remove(session_id);
                    }
                }
            }
            let file_name = destination
                .file_name()
                .unwrap_or_default()
                .to_string_lossy();
            println!(
                "Received {file_name} ({length} bytes) -> {}",
                destination.display()
            );
            let _ = io::stdout().flush();
            write_response(reader.get_mut(), 200, "OK", &[], b"")
        }
        Ok(_) => {
            drop(output);
            let _ = fs::remove_file(&destination);
            reset_upload_state(receiver, session_id, file_id);
            write_response(
                reader.get_mut(),
                400,
                "Bad Request",
                &[],
                b"Unexpected file size",
            )
        }
        Err(error) => {
            eprintln!(
                "upload failed for {} ({:?}): {error}",
                destination.display(),
                error.kind()
            );
            drop(output);
            let _ = fs::remove_file(&destination);
            reset_upload_state(receiver, session_id, file_id);
            if matches!(
                error.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) {
                write_response(
                    reader.get_mut(),
                    400,
                    "Bad Request",
                    &[],
                    b"Invalid chunked upload body",
                )
            } else {
                write_response(
                    reader.get_mut(),
                    500,
                    "Internal Server Error",
                    &[],
                    b"Upload failed",
                )
            }
        }
    }
}

fn reset_upload_state(receiver: &Receiver, session_id: &str, file_id: &str) {
    if let Some(file) = receiver
        .sessions
        .lock()
        .expect("receive sessions poisoned")
        .get_mut(session_id)
        .and_then(|session| session.files.get_mut(file_id))
    {
        file.state = UploadState::Pending;
    }
}

fn safe_file_name(remote_name: &str) -> String {
    let normalized = remote_name.replace('\\', "/");
    let last = normalized.rsplit('/').next().unwrap_or_default();
    let cleaned: String = last
        .chars()
        .filter(|character| !character.is_control() && *character != '\0')
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "received-file".to_string()
    } else {
        cleaned.to_string()
    }
}

fn available_destination(directory: &Path, name: &str, reserved: &mut HashSet<PathBuf>) -> PathBuf {
    let original = directory.join(name);
    if !original.exists() && !reserved.contains(&original) {
        reserved.insert(original.clone());
        return original;
    }
    let path = Path::new(name);
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let extension = path.extension().map(|value| value.to_string_lossy());
    for index in 1u32.. {
        let candidate_name = match &extension {
            Some(extension) => format!("{stem} ({index}).{extension}"),
            None => format!("{stem} ({index})"),
        };
        let candidate = directory.join(candidate_name);
        if !candidate.exists() && !reserved.contains(&candidate) {
            reserved.insert(candidate.clone());
            return candidate;
        }
    }
    unreachable!("there is always an available destination name")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_confirmation_defaults_to_accept() {
        assert!(accepts_transfer(""));
        assert!(accepts_transfer("\n"));
        assert!(accepts_transfer("y\n"));
        assert!(accepts_transfer("YES\n"));
        assert!(!accepts_transfer("n\n"));
        assert!(!accepts_transfer("No\n"));
    }

    #[test]
    fn remote_file_names_cannot_escape_destination() {
        assert_eq!(safe_file_name("../../secret.txt"), "secret.txt");
        assert_eq!(safe_file_name(r"..\..\secret.txt"), "secret.txt");
        assert_eq!(safe_file_name("../.."), "received-file");
    }

    #[test]
    fn device_info_uses_protocol_field_names() {
        let info = DeviceInfo::new("test".to_string(), 53317, "test-fingerprint".to_string());
        let value = serde_json::to_value(info).unwrap();
        assert_eq!(value["deviceType"], "headless");
        assert_eq!(value["port"], 53317);
        assert_eq!(value["protocol"], "http");
    }

    #[test]
    fn multicast_destination_uses_configured_port() {
        assert_eq!(multicast_addr(53318), "224.0.0.167:53318".parse().unwrap());
    }

    #[test]
    fn https_connector_initializes_with_a_client_identity() {
        let identity = LocalTlsIdentity::new().unwrap();
        assert_eq!(identity.fingerprint.len(), 64);
    }

    #[test]
    fn chunked_body_cannot_exceed_declared_file_size() {
        let encoded = b"4\r\ndata\r\n0\r\n\r\n";
        let mut reader = BufReader::new(io::Cursor::new(encoded));
        let mut output = Vec::new();
        let error = copy_chunked_body(&mut reader, &mut output, 3).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(output.is_empty());
    }

    #[test]
    fn sender_completes_prepare_and_binary_upload() {
        let payload = b"LocalSend test payload".to_vec();
        let temporary_dir = env::temp_dir().join(format!("send-test-{}", Uuid::new_v4()));
        fs::create_dir(&temporary_dir).unwrap();
        let file_path = temporary_dir.join("sample.txt");
        fs::write(&file_path, &payload).unwrap();

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let expected_payload = payload.clone();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let request = read_request_head(&mut reader).unwrap();
            assert_eq!(request.method, "POST");
            assert_eq!(request.target, format!("{API_PREFIX}/prepare-upload"));
            let body = read_request_body(&mut reader, &request, 1024 * 1024).unwrap();
            let document: Value = serde_json::from_slice(&body).unwrap();
            let file_id = document["files"]
                .as_object()
                .unwrap()
                .keys()
                .next()
                .unwrap()
                .clone();
            let mut tokens = serde_json::Map::new();
            tokens.insert(file_id.clone(), json!("test-token"));
            write_response(
                reader.get_mut(),
                200,
                "OK",
                &[("Content-Type", "application/json")],
                &serde_json::to_vec(&json!({
                    "sessionId": "test-session",
                    "files": tokens,
                }))
                .unwrap(),
            )
            .unwrap();

            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let request = read_request_head(&mut reader).unwrap();
            assert_eq!(request.method, "POST");
            let (path, query) = split_target(&request.target);
            assert_eq!(path, format!("{API_PREFIX}/upload"));
            let query = parse_query(query);
            assert_eq!(
                query.get("sessionId").map(String::as_str),
                Some("test-session")
            );
            assert_eq!(query.get("fileId"), Some(&file_id));
            assert_eq!(query.get("token").map(String::as_str), Some("test-token"));
            let body = read_request_body(&mut reader, &request, 1024 * 1024).unwrap();
            assert_eq!(body, expected_payload);
            write_response(reader.get_mut(), 200, "OK", &[], b"").unwrap();
        });

        let identity = LocalTlsIdentity::new().unwrap();
        let own_info = DeviceInfo::new("sender".to_string(), 53317, identity.fingerprint.clone());
        let peer = Peer {
            info: DeviceInfo {
                alias: "receiver".to_string(),
                version: PROTOCOL_VERSION.to_string(),
                device_model: None,
                device_type: Some("desktop".to_string()),
                fingerprint: "receiver-fingerprint".to_string(),
                port: address.port(),
                protocol: "http".to_string(),
                download: false,
            },
            address,
        };
        send_files(
            &peer,
            &own_info,
            std::slice::from_ref(&file_path),
            None,
            &identity,
        )
        .unwrap();
        server.join().unwrap();
        fs::remove_dir_all(temporary_dir).unwrap();
    }
}

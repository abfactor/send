use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use native_tls::TlsConnector;
use uuid::Uuid;

struct RunningChild(Child);

impl Drop for RunningChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn separate_processes_send_and_receive_a_binary_file() {
    let temp_dir = std::env::temp_dir().join(format!("send-process-test-{}", Uuid::new_v4()));
    let receive_dir = temp_dir.join("received");
    fs::create_dir_all(&receive_dir).unwrap();
    let source_path = temp_dir.join("payload.bin");
    let payload = b"LocalSend process test\0\x01\xff\n";
    fs::write(&source_path, payload).unwrap();

    let port_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = port_listener.local_addr().unwrap().port();
    drop(port_listener);
    let port_argument = port.to_string();
    let mut receiver = RunningChild(
        Command::new(env!("CARGO_BIN_EXE_send"))
            .args(["--receive", "--port", &port_argument])
            .current_dir(&receive_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    receiver
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(b"\n\n\n")
        .unwrap();

    let tls_connector = TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .build()
        .unwrap();
    let address = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < deadline {
        if receiver.0.try_wait().unwrap().is_some() {
            panic!("receiver exited before becoming ready");
        }
        if let Ok(stream) =
            TcpStream::connect_timeout(&address.parse().unwrap(), Duration::from_millis(100))
        {
            if let Ok(mut stream) = tls_connector.connect("localhost", stream) {
                stream
                    .write_all(
                        format!(
                            "GET /api/localsend/v2/info HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .unwrap();
                let mut response = Vec::new();
                stream.read_to_end(&mut response).unwrap();
                let response = String::from_utf8(response).unwrap();
                if response.starts_with("HTTP/1.1 200") {
                    let (_, body) = response.split_once("\r\n\r\n").unwrap();
                    let info: serde_json::Value = serde_json::from_str(body).unwrap();
                    assert_eq!(info["protocol"], "https");
                    assert_eq!(info["fingerprint"].as_str().unwrap().len(), 64);
                    ready = true;
                    break;
                }
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(ready, "receiver did not serve its HTTPS info endpoint");

    let output = Command::new(env!("CARGO_BIN_EXE_send"))
        .args([
            "--target",
            &address,
            "--port",
            &port_argument,
            "--protocol",
            "https",
        ])
        .arg(&source_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "sender failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Sent payload.bin"),
        "sender did not report successful upload"
    );
    assert_eq!(fs::read(receive_dir.join("payload.bin")).unwrap(), payload);

    let second_path = temp_dir.join("second.bin");
    let second_payload = b"Second transfer after the first";
    fs::write(&second_path, second_payload).unwrap();
    let second_output = Command::new(env!("CARGO_BIN_EXE_send"))
        .args([
            "--target",
            &address,
            "--port",
            &port_argument,
            "--protocol",
            "https",
        ])
        .arg(&second_path)
        .output()
        .unwrap();
    assert!(
        second_output.status.success(),
        "second sender failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second_output.stdout),
        String::from_utf8_lossy(&second_output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&second_output.stdout).contains("Sent second.bin"),
        "sender did not report the second upload"
    );
    assert_eq!(
        fs::read(receive_dir.join("second.bin")).unwrap(),
        second_payload
    );

    let metadata = serde_json::json!({
        "info": {
            "alias": "chunked sender",
            "version": "2.0",
            "deviceType": "desktop",
            "fingerprint": Uuid::new_v4().to_string(),
            "port": 53317,
            "protocol": "http",
            "download": false
        },
        "files": {
            "chunked-id": {
                "id": "chunked-id",
                "fileName": "chunked.bin",
                "size": payload.len(),
                "fileType": "application/octet-stream"
            }
        }
    });
    let metadata = serde_json::to_vec(&metadata).unwrap();
    let mut prepare_request = format!(
        "POST /api/localsend/v2/prepare-upload HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        metadata.len()
    )
    .into_bytes();
    prepare_request.extend_from_slice(&metadata);
    let prepare_response = send_tls_raw_request(&address, &prepare_request, &tls_connector);
    let prepare_response = String::from_utf8(prepare_response).unwrap();
    let (prepare_headers, prepare_body) = prepare_response.split_once("\r\n\r\n").unwrap();
    assert!(
        prepare_headers.starts_with("HTTP/1.1 200"),
        "{prepare_headers}"
    );
    let prepared: serde_json::Value = serde_json::from_str(prepare_body).unwrap();
    let session_id = prepared["sessionId"].as_str().unwrap();
    let token = prepared["files"]["chunked-id"].as_str().unwrap();

    let split = payload.len() / 2;
    let upload_headers = format!(
        "POST /api/localsend/v2/upload?sessionId={session_id}&fileId=chunked-id&token={token} HTTP/1.1\r\nHost: {address}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    let tcp_stream = TcpStream::connect(&address).unwrap();
    let mut upload_stream = tls_connector.connect("localhost", tcp_stream).unwrap();
    upload_stream.write_all(upload_headers.as_bytes()).unwrap();
    thread::sleep(Duration::from_millis(25));
    for chunk in [&payload[..split], &payload[split..]] {
        write!(upload_stream, "{:X}\r\n", chunk.len()).unwrap();
        upload_stream.write_all(chunk).unwrap();
        upload_stream.write_all(b"\r\n").unwrap();
        thread::sleep(Duration::from_millis(25));
    }
    upload_stream.write_all(b"0\r\n\r\n").unwrap();
    let mut upload_response = Vec::new();
    upload_stream.read_to_end(&mut upload_response).unwrap();
    let upload_response = String::from_utf8(upload_response).unwrap();
    assert!(
        upload_response.starts_with("HTTP/1.1 200"),
        "{upload_response}"
    );
    assert_eq!(fs::read(receive_dir.join("chunked.bin")).unwrap(), payload);

    let stdout = receiver.0.stdout.take().unwrap();
    let stdout_reader = thread::spawn(move || {
        let mut output = String::new();
        BufReader::new(stdout).read_to_string(&mut output).unwrap();
        output
    });
    drop(receiver);
    let receiver_output = stdout_reader.join().unwrap();
    for (name, size) in [
        ("payload.bin", payload.len()),
        ("second.bin", second_payload.len()),
        ("chunked.bin", payload.len()),
    ] {
        assert!(
            receiver_output.contains(&format!("Received {name} ({size} bytes)")),
            "receiver did not report {name} and its size:\n{receiver_output}"
        );
    }
    fs::remove_dir_all(temp_dir).unwrap();
}

fn send_tls_raw_request(address: &str, request: &[u8], connector: &TlsConnector) -> Vec<u8> {
    let tcp_stream = TcpStream::connect(address).unwrap();
    let mut stream = connector.connect("localhost", tcp_stream).unwrap();
    stream.write_all(request).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    response
}

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::net::{Ipv4Addr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::vec;

use native_tls::TlsConnector;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use mime_guess;
use hyper;

static MULTICAST_ADDR: &str = "224.0.0.167:53317";

#[derive(Serialize, Deserialize, Clone)]
#[allow(non_snake_case)]
struct Info {
    alias: String,
    version: String,
    fingerprint: String,
    deviceModel: String,
    port: u32,
    protocol: String,
    download: bool,
}

struct SharedInfo {
    info: Info,
    // alias, addr
    members: HashSet<(String, String)>,
    // file_id, path, token
    files: HashMap<String, (String, String)>,
}

// Respond to annc_msg, info_msg, receive files.
struct Server {
    shared_info: Arc<Mutex<SharedInfo>>,
}
// Broadcast and find other devices, send files.
struct Client {
    shared_info: Arc<Mutex<SharedInfo>>,
}

impl Client {
    fn discovery_announcement(&self) {
        let udp_socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let default_multicast_addr: SocketAddr = MULTICAST_ADDR.parse().unwrap();

        let info = &self.shared_info.lock().unwrap().info;

        let mut annc_body = serde_json::to_value(info).unwrap();
        annc_body["announce"] = json!(true);

        println!("{}", annc_body["port"]);

        udp_socket
            .send_to(annc_body.to_string().as_bytes(), &default_multicast_addr)
            .expect("Send annc msg failed.");
    }

    fn send_file_prep(&self, files: &Vec<String>) {
        // TODO: Find target
        let target_addr = "192.168.0.212:53317";
        let mut prep_meta_msg = json!({
            "files": {},
        });
        prep_meta_msg["info"] = serde_json::to_value(&self.shared_info.lock().unwrap().info).expect("Failed to convert info.");

        for file in files {
            let file_id = Uuid::new_v4().to_string();
            self.shared_info.lock().unwrap().files.insert(file_id.clone(), (file.to_string(), "".to_string()));
            prep_meta_msg["files"].as_object_mut().unwrap().insert(file_id.clone(), self.file_info(&file, &file_id));
        }

        // Overflow?
        let mut buf = [0u8; 1024];
        let body = serde_json::to_string(&prep_meta_msg).unwrap();

        // Extremely UNSAFE. But I don't care.
        let connector = TlsConnector::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let stream = TcpStream::connect(target_addr).unwrap();

        let payload = format!(
            "{}{}{}{}\r\n\r\n{}",
            "POST /api/localsend/v2/prepare-upload HTTP/1.1\r\n",
            "Content-Type: application/json; charset=utf-8\r\n",
            "Content-Length: ",
            body.len(),
            body
        );

        buf[..payload.len()].copy_from_slice(payload.as_bytes());

        let mut stream = connector
            .connect(format!("{}", target_addr).as_str(), stream)
            .unwrap();
        let _ = stream.write_all(buf.as_ref()).unwrap();
        let _ = stream.flush();

        let mut response = Vec::<u8>::new();
        stream.read_to_end(&mut response).unwrap();
        // Handle response.

        println!("Resp:\n{:?}", String::from_utf8(response));
    }

    fn send_files(&self) {

    }

    fn file_info(&self, file: &String, file_id: &String) -> serde_json::Value {
        let path = Path::new(file);
        let file_name = path.file_name().unwrap().to_str().unwrap().to_string();
        let file_size = std::fs::metadata(&path).unwrap().len();
        let file_type = match mime_guess::from_path(path).first() {
            Some(mime) => mime.to_string(),
            _ => "application/data".to_string(),
        };

        json!({
            "id": file_id,
            "fileName": file_name,
            "fileType": file_type,
            "size": file_size,
        })
    } 
}

impl Server {
    // TODO: Move to another thread.
    fn query_members(&self) {
        let listen_socket = UdpSocket::bind("0.0.0.0:53317").unwrap();

        let default_multiaddr = Ipv4Addr::new(224, 0, 0, 167);

        listen_socket
            .join_multicast_v4(&default_multiaddr, &Ipv4Addr::UNSPECIFIED)
            .unwrap();

        let mut buf = [0u8; 1024];

        loop {
            let (bytes_cnt, src_addr) = listen_socket.recv_from(&mut buf).expect("not recved");
            let _rec_data = match str::from_utf8(&buf[..bytes_cnt]) {
                Ok(data) => {
                    // Deserialize json, save alias name and addrs.
                    let member_info: Info = serde_json::from_str(data).unwrap();
                    // println!("member alias: {}, src ip: {}", member_info.alias, src_addr.ip());
                    self.shared_info
                        .lock()
                        .unwrap()
                        .members
                        .insert((member_info.alias, src_addr.ip().to_string()));
                    // println!("sizeof members hashset {}", self.shared_info.lock().unwrap().members.len());
                    data
                }
                Err(e) => {
                    println!("Error{} ", e);
                    continue;
                }
            };
        }
    }
}

fn main() {
    let info_json: &str = r#" {
        "alias": "Nice Orange",
        "version": "2.0",
        "deviceModel": "Samsung",
        "deviceType": "headless",
        "fingerprint": "random string",
        "port": 53317,
        "protocol": "https",
        "download": true } "#;

    let shared_info = Arc::new(Mutex::new(SharedInfo {
        info: serde_json::from_str::<Info>(&info_json).unwrap(),
        members: HashSet::new(),
        files: HashMap::new(),
    }));

    let client = Client {
        shared_info: Arc::clone(&shared_info),
    };
    let server = Server {
        shared_info: Arc::clone(&shared_info),
    };

    client.discovery_announcement();
    //server.query_members();
    client.send_file_prep(&vec!["/home/y/.bashrc".to_string(), "/home/y/.npmrc".to_string()]);
}

/******************

#[allow(unused_variables)]
fn foo() {
    // Announcment message.
    let annc_udp_msg: &str = r#"
    {
        "alias": "Nice Orange",
        "version": "2.0",
        "deviceModel": "Samsung",
        "deviceType": "mobile",
        "fingerprint": "random string",
        "port": 53317,
        "protocol": "https",
        "download": true,
        "announce": true
    }
    "#;

    // POST /api/localsend/v2/register
    let annc_resp_msg: &str = r#"
    {
        "alias": "Secret Banana",
        "version": "2.0",
        "deviceModel": "Windows",
        "deviceType": "desktop",
        "fingerprint": "random string",
        "port": 53317,
        "protocol": "https",
        "download": true,
    }
    "#;

    // As fallback, members can respond via Multicast/UDP.
    let annc_resp_fallback_udp_msg: &str = r#"
    {
        "alias": "Secret Banana",
        "version": "2.0",
        "deviceModel": "Windows",
        "deviceType": "desktop",
        "fingerprint": "random string",
        "port": 53317,
        "protocol": "https",
        "download": true,
        "announce": false,
    }
    "#;

    // Transform preparation
    // Post /api/localsend/v2/prepare-upload[?pin=123456]
    let prep_meta_msg: &str = r#"
    {
        "info": {
            "alias": "Nice Orange",
            "version": "2.0",
            "deviceModel": "Samsung",
            "deviceType": "mobile",
            "fingerprint": "random string",
            "port": 53317,
            "protocol": "https",
            "download": true,
        },
        "files": {
            "file id": {
                "id": "another file id",
                "fileName": "another image.jpg",
                "size": 1234,
                "fileType": "image/jpeg",
                "sha256": "*sha256 hash*",
                "preview": "*preview data*"
            }
        }
    }
    "#;

    // Send
    // POST /api/localsend/v2/upload?sessionId=mySessionId&fileId=someFileId&token=someFileToken
    // Cancel
    // POST /api/localsend/v2/cancel?sessionId=mySessionId
    let prep_resp_msg: &str = r#"
    {
        "sessionId": "mySessionId",
        "files": {
            "someFileId": "someFileToken",
        }
    }
    "#;

    // Info
    let get_info_resp_msg: &str = r#"
    {
        "alias": "Nice Orange",
        "version": "2.0",
        "deviceModel": "Samsung",
        "deviceType": "mobile",
        "fingerprint": "random string",
        "download": true,
    }
    "#;
}

*****************************/

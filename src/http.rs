use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::tls::LocalTlsIdentity;

#[derive(Debug)]
pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) content_length: Option<u64>,
    pub(crate) transfer_encoding: Option<String>,
}

#[derive(Debug)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) reason: String,
    pub(crate) body: Vec<u8>,
}

pub(crate) trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

pub(crate) fn read_request_head<R: Read>(reader: &mut BufReader<R>) -> io::Result<HttpRequest> {
    let mut first_line = String::new();
    if reader.read_line(&mut first_line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty request",
        ));
    }
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    if method.is_empty() || target.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid request line",
        ));
    }
    let mut headers = HashMap::new();
    let mut total = first_line.len();
    loop {
        let mut line = String::new();
        let length = reader.read_line(&mut line)?;
        if length == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete HTTP headers",
            ));
        }
        total += length;
        if total > 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP headers are too large",
            ));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let content_length = headers
        .get("content-length")
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length"))
        })
        .transpose()?;
    let transfer_encoding = headers.get("transfer-encoding").cloned();
    Ok(HttpRequest {
        method,
        target,
        content_length,
        transfer_encoding,
    })
}

pub(crate) fn copy_chunked_body<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    max_length: u64,
) -> io::Result<u64> {
    let mut total = 0u64;
    loop {
        let line = read_chunk_line(reader)?;
        let line = std::str::from_utf8(&line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let size = u64::from_str_radix(line.split(';').next().unwrap_or_default().trim(), 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if size == 0 {
            let mut trailer_size = 0usize;
            loop {
                let trailer = read_chunk_line(reader)?;
                if trailer.is_empty() {
                    return Ok(total);
                }
                trailer_size += trailer.len() + 2;
                if trailer_size > 64 * 1024 || !trailer.contains(&b':') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid chunk trailer",
                    ));
                }
            }
        }
        if size > max_length.saturating_sub(total) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked body exceeds expected file size",
            ));
        }
        let copied = io::copy(&mut (&mut *reader).take(size), writer)?;
        if copied != size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete chunk data",
            ));
        }
        let mut terminator = [0; 2];
        reader.read_exact(&mut terminator)?;
        if terminator != *b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk terminator",
            ));
        }
        total += size;
    }
}

fn read_chunk_line<R: BufRead>(reader: &mut R) -> io::Result<Vec<u8>> {
    const MAX_LINE_LENGTH: u64 = 8 * 1024;
    let mut line = Vec::new();
    let length = (&mut *reader)
        .take(MAX_LINE_LENGTH + 1)
        .read_until(b'\n', &mut line)?;
    if length == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "incomplete chunked body",
        ));
    }
    if length as u64 > MAX_LINE_LENGTH || !line.ends_with(b"\r\n") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid chunk line",
        ));
    }
    line.truncate(line.len() - 2);
    Ok(line)
}

pub(crate) fn read_request_body<R: BufRead>(
    reader: &mut R,
    request: &HttpRequest,
    max_length: u64,
) -> io::Result<Vec<u8>> {
    if let Some(encoding) = &request.transfer_encoding {
        if request.content_length.is_some() || !encoding.eq_ignore_ascii_case("chunked") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported request body framing",
            ));
        }
        let mut body = Vec::new();
        copy_chunked_body(reader, &mut body, max_length)?;
        return Ok(body);
    }
    let length = request.content_length.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Content-Length or chunked Transfer-Encoding is required",
        )
    })?;
    if length > max_length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request body is too large",
        ));
    }
    let mut body = vec![0; length as usize];
    reader.read_exact(&mut body)?;
    Ok(body)
}

pub(crate) fn write_response<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    )?;
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(body)?;
    stream.flush()
}

pub(crate) fn split_target(target: &str) -> (&str, &str) {
    match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    }
}

pub(crate) fn parse_query(query: &str) -> HashMap<String, String> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .filter_map(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            Some((decode_query_component(key)?, decode_query_component(value)?))
        })
        .collect()
}

pub(crate) fn encode_query_component(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn decode_query_component(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok()?;
                decoded.push(u8::from_str_radix(hex, 16).ok()?);
                index += 3;
            }
            b'%' => return None,
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).ok()
}

fn open_connection(
    address: SocketAddr,
    protocol: &str,
    identity: &LocalTlsIdentity,
) -> Result<Box<dyn ReadWrite>, String> {
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(10))
        .map_err(|error| format!("cannot connect to {address}: {error}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(60)))
        .map_err(|error| error.to_string())?;
    match protocol {
        "http" => Ok(Box::new(stream)),
        "https" => {
            let tls = identity
                .connector
                .connect(&address.ip().to_string(), stream)
                .map_err(|error| format!("TLS connection to {address} failed: {error}"))?;
            Ok(Box::new(tls))
        }
        other => Err(format!("unsupported peer protocol: {other}")),
    }
}

pub(crate) fn http_request<F>(
    address: SocketAddr,
    protocol: &str,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    content_length: u64,
    identity: &LocalTlsIdentity,
    write_body: F,
) -> Result<HttpResponse, String>
where
    F: FnOnce(&mut dyn Write) -> io::Result<()>,
{
    let mut stream = open_connection(address, protocol, identity)?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nContent-Length: {content_length}\r\nConnection: close\r\n"
    )
    .map_err(|error| error.to_string())?;
    if let Some(content_type) = content_type {
        write!(stream, "Content-Type: {content_type}\r\n").map_err(|error| error.to_string())?;
    }
    stream
        .write_all(b"\r\n")
        .map_err(|error| error.to_string())?;
    write_body(stream.as_mut()).map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())?;
    read_http_response(stream)
}

fn read_http_response(stream: Box<dyn ReadWrite>) -> Result<HttpResponse, String> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|error| error.to_string())?;
    let mut status_parts = status_line.split_whitespace();
    let _version = status_parts.next();
    let status = status_parts
        .next()
        .ok_or_else(|| "invalid HTTP response status line".to_string())?
        .parse::<u16>()
        .map_err(|_| "invalid HTTP response status".to_string())?;
    let reason = status_parts.collect::<Vec<_>>().join(" ");
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|error| error.to_string())?;
        if line.is_empty() {
            return Err("incomplete HTTP response headers".to_string());
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let body = if (100..200).contains(&status) || status == 204 || status == 304 {
        Vec::new()
    } else if let Some(length) = headers.get("content-length") {
        let length = length
            .parse::<usize>()
            .map_err(|_| "invalid response Content-Length".to_string())?;
        let mut body = vec![0; length];
        reader
            .read_exact(&mut body)
            .map_err(|error| format!("incomplete HTTP response body: {error}"))?;
        body
    } else {
        let mut body = Vec::new();
        reader
            .read_to_end(&mut body)
            .map_err(|error| error.to_string())?;
        if headers
            .get("transfer-encoding")
            .is_some_and(|value| value.eq_ignore_ascii_case("chunked"))
        {
            decode_chunked(&body)?
        } else {
            body
        }
    };
    Ok(HttpResponse {
        status,
        reason,
        body,
    })
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    let mut cursor = 0;
    loop {
        let line_end = input[cursor..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|position| cursor + position)
            .ok_or_else(|| "malformed chunked response".to_string())?;
        let line = std::str::from_utf8(&input[cursor..line_end])
            .map_err(|_| "malformed chunk size".to_string())?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or(""), 16)
            .map_err(|_| "malformed chunk size".to_string())?;
        cursor = line_end + 2;
        if size == 0 {
            return Ok(output);
        }
        let end = cursor
            .checked_add(size)
            .filter(|end| *end + 2 <= input.len())
            .ok_or_else(|| "truncated chunked response".to_string())?;
        output.extend_from_slice(&input[cursor..end]);
        if &input[end..end + 2] != b"\r\n" {
            return Err("malformed chunk terminator".to_string());
        }
        cursor = end + 2;
    }
}

pub(crate) fn response_body_suffix(body: &[u8]) -> String {
    if body.is_empty() {
        String::new()
    } else {
        format!(
            ": {}",
            String::from_utf8_lossy(body)
                .trim()
                .chars()
                .take(240)
                .collect::<String>()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_query_component, encode_query_component, parse_query};

    #[test]
    fn query_components_round_trip() {
        let value = "file name + 中文&value";
        assert_eq!(
            decode_query_component(&encode_query_component(value)).as_deref(),
            Some(value)
        );
        assert!(decode_query_component("%GG").is_none());
    }

    #[test]
    fn query_parser_decodes_values() {
        let values = parse_query("sessionId=one%20two&token=a%2Bb");
        assert_eq!(values.get("sessionId").map(String::as_str), Some("one two"));
        assert_eq!(values.get("token").map(String::as_str), Some("a+b"));
    }
}

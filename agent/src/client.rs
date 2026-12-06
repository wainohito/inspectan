//! Client for the inspectan socket service.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

pub fn socket_path() -> String {
    std::env::var("INSPECTAN_SOCKET").unwrap_or_else(|_| "/run/inspectan/inspectan.sock".into())
}

pub struct Client {
    pub stream: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Client {
    pub fn request(cmd: &str, ack: &[String], origin: &str) -> std::io::Result<Client> {
        let mut stream = UnixStream::connect(socket_path())?;
        let req = json!({"cmd": cmd, "ack": ack, "origin": origin});
        stream.write_all(format!("{}\n", req).as_bytes())?;
        let reader = BufReader::new(stream.try_clone()?);
        Ok(Client { stream, reader })
    }

    pub fn next(&mut self) -> Option<Value> {
        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => serde_json::from_str(&line).ok(),
        }
    }
}

/// One-shot request returning the first reply.
pub fn query(cmd: &str) -> Option<Value> {
    Client::request(cmd, &[], "query").ok()?.next()
}

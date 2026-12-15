//! Minimal HTTP/1.1 JSON client over `tokio::net::TcpStream`.
//!
//! The crate intentionally carries no TLS stack and no HTTP client dependency:
//! the CLI talks to the local gateway/API over plain `http://`. Anything else is
//! rejected rather than silently downgraded.

use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::CliError;

/// Upper bound on a response body; the API never returns more than this.
const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_HEADER: usize = 64 * 1024;

/// Parsed `http://host:port/prefix` base URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub prefix: String,
}

impl Endpoint {
    /// Parses a base URL. Only `http://` is accepted.
    pub fn parse(base: &str) -> Result<Self, CliError> {
        let rest = base.trim().trim_end_matches('/');
        let rest = rest.strip_prefix("http://").ok_or_else(|| {
            CliError::Config("api base must start with http:// (TLS is not supported)".into())
        })?;

        let (authority, prefix) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            return Err(CliError::Config("api base has no host".into()));
        }

        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() => {
                let port = port
                    .parse::<u16>()
                    .map_err(|_| CliError::Config("api base has an invalid port".into()))?;
                (host.to_string(), port)
            }
            _ => (authority.to_string(), 80),
        };

        Ok(Self {
            host,
            port,
            prefix,
        })
    }

    fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// `POST` a JSON body and decode the JSON response.
pub async fn post_json<T: Serialize, R: DeserializeOwned>(
    base: &str,
    path: &str,
    token: Option<&str>,
    body: &T,
) -> Result<R, CliError> {
    let payload = serde_json::to_vec(body)?;
    let (status, bytes) = send("POST", base, path, token, Some(&payload)).await?;
    decode(status, &bytes)
}

/// `GET` a JSON resource.
pub async fn get_json<R: DeserializeOwned>(
    base: &str,
    path: &str,
    token: Option<&str>,
) -> Result<R, CliError> {
    let (status, bytes) = send("GET", base, path, token, None).await?;
    decode(status, &bytes)
}

fn decode<R: DeserializeOwned>(status: u16, bytes: &[u8]) -> Result<R, CliError> {
    if !(200..300).contains(&status) {
        return Err(parse_error(status, bytes));
    }
    serde_json::from_slice(bytes).map_err(|_| CliError::Protocol("malformed JSON response".into()))
}

/// Extracts `{"error":{"code","message"}}`; falls back to a generic message.
fn parse_error(status: u16, bytes: &[u8]) -> CliError {
    #[derive(serde::Deserialize)]
    struct Envelope {
        error: Inner,
    }
    #[derive(serde::Deserialize)]
    struct Inner {
        code: String,
        message: String,
    }

    match serde_json::from_slice::<Envelope>(bytes) {
        Ok(Envelope { error }) => CliError::Api {
            status,
            code: error.code,
            message: error.message,
        },
        Err(_) => CliError::Api {
            status,
            code: "internal".into(),
            message: format!("unexpected response (HTTP {status})"),
        },
    }
}

async fn send(
    method: &str,
    base: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), CliError> {
    let endpoint = Endpoint::parse(base)?;
    let target = format!("{}{}", endpoint.prefix, path);

    let mut request = String::with_capacity(256);
    request.push_str(&format!("{method} {target} HTTP/1.1\r\n"));
    request.push_str(&format!("Host: {}\r\n", endpoint.authority()));
    request.push_str("Accept: application/json\r\n");
    request.push_str("Connection: close\r\n");
    request.push_str("User-Agent: cryptic-cli\r\n");
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if let Some(body) = body {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");

    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|err| CliError::Network(format!("cannot reach {}: {err}", endpoint.authority())))?;

    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|err| CliError::Network(format!("request write failed: {err}")))?;
    if let Some(body) = body {
        stream
            .write_all(body)
            .await
            .map_err(|err| CliError::Network(format!("request write failed: {err}")))?;
    }
    stream
        .flush()
        .await
        .map_err(|err| CliError::Network(format!("request flush failed: {err}")))?;

    let mut raw = Vec::with_capacity(1024);
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|err| CliError::Network(format!("response read failed: {err}")))?;

    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>), CliError> {
    let split = find_header_end(raw)
        .ok_or_else(|| CliError::Protocol("truncated HTTP response".into()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| CliError::Protocol("non-UTF-8 HTTP headers".into()))?;
    if head.len() > MAX_HEADER {
        return Err(CliError::Protocol("HTTP headers too large".into()));
    }

    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| CliError::Protocol("missing status line".into()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| CliError::Protocol("malformed status line".into()))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => {
                content_length = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| CliError::Protocol("invalid Content-Length".into()))?,
                );
            }
            "transfer-encoding" => {
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
            _ => {}
        }
    }

    let body = &raw[split + 4..];
    let body = if chunked {
        dechunk(body)?
    } else if let Some(len) = content_length {
        if body.len() < len {
            return Err(CliError::Protocol("truncated HTTP body".into()));
        }
        body[..len].to_vec()
    } else {
        body.to_vec()
    };

    if body.len() > MAX_BODY {
        return Err(CliError::Protocol("HTTP body too large".into()));
    }
    Ok((status, body))
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

fn dechunk(mut body: &[u8]) -> Result<Vec<u8>, CliError> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| CliError::Protocol("truncated chunk header".into()))?;
        let size_text = std::str::from_utf8(&body[..line_end])
            .map_err(|_| CliError::Protocol("invalid chunk header".into()))?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| CliError::Protocol("invalid chunk size".into()))?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size + 2 {
            return Err(CliError::Protocol("truncated chunk body".into()));
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use tokio::net::TcpListener;

    #[derive(Debug, Deserialize, PartialEq)]
    struct Echo {
        ok: bool,
        value: String,
    }

    /// Serves exactly one canned response and returns the bound address.
    async fn fake_server(response: &'static str) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            socket.write_all(response.as_bytes()).await.expect("write");
            let _ = socket.shutdown().await;
        });
        addr
    }

    #[tokio::test]
    async fn parses_200_json() {
        let addr = fake_server(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n\
             {\"ok\":true,\"value\":\"hello\"}",
        )
        .await;

        let base = format!("http://{addr}");
        let body: Echo = get_json(&base, "/api/v1/health", None)
            .await
            .expect("200 decodes");
        assert_eq!(
            body,
            Echo {
                ok: true,
                value: "hello".into()
            }
        );
    }

    #[tokio::test]
    async fn parses_401_error_envelope() {
        let payload = r#"{"error":{"code":"invalid_credentials","message":"bad login"}}"#;
        let response: &'static str = Box::leak(
            format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            )
            .into_boxed_str(),
        );
        let addr = fake_server(response).await;

        let base = format!("http://{addr}");
        let err = post_json::<_, Echo>(
            &base,
            "/api/v1/auth/login",
            None,
            &serde_json::json!({"org_slug":"acme"}),
        )
        .await
        .expect_err("401 is an error");

        match err {
            CliError::Api {
                status,
                code,
                message,
            } => {
                assert_eq!(status, 401);
                assert_eq!(code, "invalid_credentials");
                assert_eq!(message, "bad login");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn decodes_chunked_body() {
        // Two chunks: `{"ok":true,` (11 bytes) and `"value":"hi"}` (13 bytes).
        let addr = fake_server(concat!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "b\r\n{\"ok\":true,\r\n",
            "d\r\n\"value\":\"hi\"}\r\n",
            "0\r\n\r\n",
        ))
        .await;

        let base = format!("http://{addr}");
        let body: Echo = get_json(&base, "/api/v1/health", None)
            .await
            .expect("chunked decodes");
        assert_eq!(body.value, "hi");
    }

    #[test]
    fn endpoint_parsing() {
        let endpoint = Endpoint::parse("http://127.0.0.1:8080").expect("parses");
        assert_eq!(endpoint.host, "127.0.0.1");
        assert_eq!(endpoint.port, 8080);
        assert_eq!(endpoint.prefix, "");

        let endpoint = Endpoint::parse("http://localhost/api").expect("parses");
        assert_eq!(endpoint.port, 80);
        assert_eq!(endpoint.prefix, "/api");

        assert!(Endpoint::parse("https://example.com").is_err());
        assert!(Endpoint::parse("127.0.0.1:8080").is_err());
    }
}

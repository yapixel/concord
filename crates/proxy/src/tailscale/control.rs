use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use concord_common::{Address, BoxStream, DialCx, DialEnv, Initiator, Tasks};
use concord_net::dial_stream;
use concord_tls::{TlsConnector, TlsOptions, TrustStore};
use http::{Request, StatusCode};
use ruzstd::decoding::StreamingDecoder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use super::crypto::{
    CURRENT_CAPABILITY_VERSION, ControlHandshake, MKEY_PREFIX, NoiseStream, parse_prefixed_key,
};
use super::wire::{KeyResponse, MapRequest, MapResponse, RegisterRequest, RegisterResponse};
use crate::node::Egress;

const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_MAP_FRAME_BYTES: usize = 32 * 1024 * 1024;
const TS2021_UPGRADE_HEADER: &str = "tailscale-control-protocol";

#[derive(Clone)]
pub(crate) struct DialLink {
    pub(crate) env: Arc<DialEnv>,
    pub(crate) egress: Egress,
    pub(crate) trust: Arc<TrustStore>,
}

impl DialLink {
    pub(crate) async fn connect_tcp(&self, host: &str, port: u16) -> io::Result<BoxStream> {
        let target = Address::new(host, port);
        let deadline = tokio::time::Instant::now() + CONTROL_CONNECT_TIMEOUT;
        let cx = DialCx::new(&self.env, Initiator::Proxy, Some(deadline));
        match self.egress.via() {
            Some(via) => {
                let inner = cx.enter(self.egress.name())?;
                self.env.nodes.dial_via(via, &inner, &target).await
            }
            None => {
                let opts = self.egress.sock_opts(&self.env);
                dial_stream(&cx, &target, self.egress.version(), &opts).await
            }
        }
    }

    pub(crate) async fn connect_tls(
        &self,
        host: &str,
        port: u16,
        sni: &str,
        alpn: Vec<String>,
        insecure: bool,
    ) -> io::Result<BoxStream> {
        let raw = self.connect_tcp(host, port).await?;
        let opts = TlsOptions {
            server_name: Some(sni.to_string()),
            alpn,
            skip_cert_verify: insecure,
            ..TlsOptions::default()
        };
        let connector = TlsConnector::new(opts, self.trust.clone())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        let tls = connector.connect_unaligned(raw, sni).await?;
        Ok(Box::new(tls))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ControlEndpoint {
    pub(crate) https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) base_path: String,
    pub(crate) authority: String,
}

impl ControlEndpoint {
    pub(crate) fn parse(raw: &str) -> io::Result<Self> {
        let url = if raw.trim().is_empty() {
            DEFAULT_CONTROL_URL
        } else {
            raw.trim()
        };
        let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            (true, url)
        };
        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tailscale control-url missing host",
            ));
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = split_authority(authority, default_port)?;
        Ok(ControlEndpoint {
            https,
            host,
            port,
            base_path: path_part.to_string(),
            authority: authority.to_string(),
        })
    }

    fn path(&self, suffix: &str) -> String {
        if self.base_path.is_empty() {
            suffix.to_string()
        } else {
            format!("{}{}", self.base_path, suffix)
        }
    }

    async fn connect_raw(&self, link: &DialLink) -> io::Result<BoxStream> {
        if self.https {
            link.connect_tls(
                &self.host,
                self.port,
                &self.host,
                vec!["http/1.1".to_string()],
                false,
            )
            .await
        } else {
            link.connect_tcp(&self.host, self.port).await
        }
    }
}

fn split_authority(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid IPv6 control authority",
            ));
        };
        let port = match after.strip_prefix(':') {
            Some(port_str) => port_str
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?,
            None => default_port,
        };
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.contains(':') => {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
            Ok((host.to_string(), port))
        }
        _ => Ok((authority.to_string(), default_port)),
    }
}

pub(crate) async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(u16, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        if let Some(chunk) = tmp.get(..n) {
            buf.extend_from_slice(chunk);
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_text = String::from_utf8_lossy(buf.get(..pos).unwrap_or(&[])).into_owned();
            let rest = buf.get(pos + 4..).unwrap_or(&[]).to_vec();
            let status_line = head_text.lines().next().unwrap_or_default();
            let code = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad HTTP status"))?;
            return Ok((code, head_text, rest));
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response header too large",
            ));
        }
    }
}

fn find_header<'a>(head: &'a str, target: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(target).then_some(v.trim())
    })
}

async fn read_http1_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    head: &str,
    mut leftover: Vec<u8>,
) -> io::Result<Vec<u8>> {
    if find_header(head, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        return decode_chunked(stream, leftover).await;
    }
    if let Some(len) = find_header(head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        while leftover.len() < len {
            let mut tmp = vec![0u8; (len - leftover.len()).min(8192)];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            if let Some(chunk) = tmp.get(..n) {
                leftover.extend_from_slice(chunk);
            }
        }
        leftover.truncate(len);
        return Ok(leftover);
    }
    stream.read_to_end(&mut leftover).await?;
    Ok(leftover)
}

async fn decode_chunked<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut raw: Vec<u8>,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        while !raw.windows(2).any(|w| w == b"\r\n") {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            if let Some(chunk) = tmp.get(..n) {
                raw.extend_from_slice(chunk);
            }
        }
        let line_end = raw
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| io::Error::other("missing chunk size"))?;
        let size_line = String::from_utf8_lossy(raw.get(..line_end).unwrap_or(&[]));
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        raw.drain(..line_end + 2);
        if size == 0 {
            return Ok(out);
        }
        while raw.len() < size + 2 {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            if let Some(chunk) = tmp.get(..n) {
                raw.extend_from_slice(chunk);
            }
        }
        if let Some(chunk) = raw.get(..size) {
            out.extend_from_slice(chunk);
        }
        raw.drain(..size + 2);
    }
}

pub(crate) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(prefix: Vec<u8>, inner: S) -> Self {
        PrefixedStream {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = self.prefix.get(self.pos..).unwrap_or(&[]);
            let take = avail.len().min(buf.remaining());
            if let Some(chunk) = avail.get(..take) {
                buf.put_slice(chunk);
            }
            self.pos += take;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) async fn fetch_server_key(
    endpoint: &ControlEndpoint,
    link: &DialLink,
) -> io::Result<[u8; 32]> {
    let mut stream = endpoint.connect_raw(link).await?;
    let path = endpoint.path(&format!("/key?v={CURRENT_CAPABILITY_VERSION}"));
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
        endpoint.authority
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let (status, head, rest) = read_http_head(&mut stream).await?;
    let body = read_http1_body(&mut stream, &head, rest).await?;
    if status != 200 {
        return Err(io::Error::other(format!(
            "control /key returned HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        )));
    }
    let key_resp: KeyResponse = serde_json::from_slice(&body)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    parse_prefixed_key(&key_resp.public_key, MKEY_PREFIX)
}

pub(crate) struct NoiseH2Client {
    sender: h2::client::SendRequest<Bytes>,
    host: String,
    base_path: String,
}

impl NoiseH2Client {
    pub(crate) async fn connect(
        endpoint: &ControlEndpoint,
        link: &DialLink,
        machine_priv: [u8; 32],
        server_pub: [u8; 32],
        tasks: &Tasks,
    ) -> io::Result<Self> {
        let mut raw = endpoint.connect_raw(link).await?;
        let (init_b64, handshake) =
            ControlHandshake::start(machine_priv, server_pub, CURRENT_CAPABILITY_VERSION)?;
        let path = endpoint.path("/ts2021");
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nUpgrade: {TS2021_UPGRADE_HEADER}\r\nConnection: upgrade\r\nX-Tailscale-Handshake: {init_b64}\r\nContent-Length: 0\r\n\r\n",
            endpoint.authority
        );
        raw.write_all(req.as_bytes()).await?;
        raw.flush().await?;
        let (status, head, rest) = read_http_head(&mut raw).await?;
        if status != 101 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("ts2021 upgrade rejected with HTTP {status}"),
            ));
        }
        let upgraded = find_header(&head, "upgrade").unwrap_or_default();
        if !upgraded.eq_ignore_ascii_case(TS2021_UPGRADE_HEADER) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected upgrade header {upgraded}"),
            ));
        }
        let noise: NoiseStream<PrefixedStream<BoxStream>> =
            handshake.finish(PrefixedStream::new(rest, raw)).await?;
        let (sender, conn) = h2::client::Builder::new()
            .handshake::<_, Bytes>(noise)
            .await
            .map_err(io::Error::other)?;
        tasks.spawn(async move {
            let _ = conn.await;
        });
        Ok(NoiseH2Client {
            sender,
            host: endpoint.authority.clone(),
            base_path: endpoint.base_path.clone(),
        })
    }

    fn full_uri(&self, suffix: &str) -> String {
        format!("https://{}{}{suffix}", self.host, self.base_path)
    }

    async fn post_stream(
        &mut self,
        suffix: &str,
        node_key: &str,
        old_node_key: Option<&str>,
        json_body: &[u8],
    ) -> io::Result<h2::RecvStream> {
        let mut ready = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(io::Error::other)?;
        let mut builder = Request::builder()
            .method("POST")
            .uri(self.full_uri(suffix))
            .header("content-type", "application/json")
            .header("ts-lb", node_key);
        if let Some(old) = old_node_key
            && !old.is_empty()
        {
            builder = builder.header("ts-lb", old);
        }
        let req = builder
            .body(())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        let (resp_fut, mut send_stream) =
            ready.send_request(req, false).map_err(io::Error::other)?;
        send_stream
            .send_data(Bytes::copy_from_slice(json_body), true)
            .map_err(io::Error::other)?;
        let resp = resp_fut.await.map_err(io::Error::other)?;
        let status = resp.status();
        let mut body_stream = resp.into_body();
        if status != StatusCode::OK {
            let mut err_bytes = Vec::new();
            while let Some(chunk) = body_stream.data().await {
                if let Ok(c) = chunk {
                    let _ = body_stream.flow_control().release_capacity(c.len());
                    err_bytes.extend_from_slice(&c);
                }
            }
            return Err(io::Error::other(format!(
                "control {suffix} HTTP {status}: {}",
                String::from_utf8_lossy(&err_bytes)
            )));
        }
        Ok(body_stream)
    }

    pub(crate) async fn register(&mut self, req: &RegisterRequest) -> io::Result<RegisterResponse> {
        let json_bytes = serde_json::to_vec(req).map_err(io::Error::other)?;
        let mut body = self
            .post_stream(
                "/machine/register",
                &req.node_key,
                Some(req.old_node_key.as_str()),
                &json_bytes,
            )
            .await?;
        let mut raw = Vec::new();
        while let Some(chunk) = body.data().await {
            let bytes = chunk.map_err(io::Error::other)?;
            let _ = body.flow_control().release_capacity(bytes.len());
            raw.extend_from_slice(&bytes);
        }
        let decoded = maybe_decompress(&raw)?;
        serde_json::from_slice(&decoded)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    pub(crate) async fn poll_map(
        &mut self,
        req: &MapRequest,
        tx: mpsc::Sender<MapResponse>,
    ) -> io::Result<()> {
        let json_bytes = serde_json::to_vec(req).map_err(io::Error::other)?;
        let mut body = self
            .post_stream("/machine/map", &req.node_key, None, &json_bytes)
            .await?;
        let mut buf = BytesMut::with_capacity(16 * 1024);
        while let Some(chunk) = body.data().await {
            let bytes = chunk.map_err(io::Error::other)?;
            let _ = body.flow_control().release_capacity(bytes.len());
            buf.extend_from_slice(&bytes);
            while buf.len() >= 4 {
                let Some((len_arr, _)) = buf.split_first_chunk::<4>() else {
                    break;
                };
                let frame_len = u32::from_le_bytes(*len_arr) as usize;
                if frame_len > MAX_MAP_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "map response frame exceeds cap",
                    ));
                }
                if buf.len() < 4 + frame_len {
                    break;
                }
                buf.advance(4);
                let frame = buf.split_to(frame_len);
                let decoded = maybe_decompress(&frame)?;
                let msg: MapResponse = serde_json::from_slice(&decoded)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                if tx.send(msg).await.is_err() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

fn maybe_decompress(raw: &[u8]) -> io::Result<Vec<u8>> {
    let trimmed = raw.iter().copied().find(|b| !b.is_ascii_whitespace());
    if matches!(trimmed, Some(b'{')) {
        return Ok(raw.to_vec());
    }
    // Check zstd magic: 0x28 0xB5 0x2F 0xFD
    if raw.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let mut decoder = StreamingDecoder::new(raw)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut out)?;
        return Ok(out);
    }
    Ok(raw.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_control_endpoints_and_passthrough_json() {
        let ep = ControlEndpoint::parse("").unwrap();
        assert_eq!(
            (ep.https, ep.host.as_str(), ep.port),
            (true, "controlplane.tailscale.com", 443)
        );

        let hs = ControlEndpoint::parse("http://127.0.0.1:8080/hs/").unwrap();
        assert_eq!(
            (hs.https, hs.host.as_str(), hs.port, hs.base_path.as_str()),
            (false, "127.0.0.1", 8080, "/hs")
        );

        let sample = br#"{"KeepAlive":true}"#;
        assert_eq!(maybe_decompress(sample).unwrap(), sample);
    }
}

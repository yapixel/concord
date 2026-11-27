use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{BoxStream, Tasks};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

use super::control::{DialLink, PrefixedStream, read_http_head};
use super::crypto::{curve25519_public, nacl_box_open, nacl_box_seal};
use super::wire::{DERPMapMsg, DERPRegionMsg};

const DERP_MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";
const FRAME_SERVER_KEY: u8 = 0x01;
const FRAME_CLIENT_INFO: u8 = 0x02;
const FRAME_SERVER_INFO: u8 = 0x03;
const FRAME_SEND_PACKET: u8 = 0x04;
const FRAME_RECV_PACKET: u8 = 0x05;
const FRAME_KEEP_ALIVE: u8 = 0x06;
const FRAME_NOTE_PREFERRED: u8 = 0x07;
const FRAME_PEER_GONE: u8 = 0x08;
const FRAME_PING: u8 = 0x12;
const FRAME_PONG: u8 = 0x13;
const MAX_DERP_FRAME: usize = 256 * 1024;
const DERP_PROTOCOL_VERSION: u8 = 2;

#[derive(Serialize)]
struct DerpClientInfo {
    version: u8,
    #[serde(rename = "CanAckPings")]
    can_ack_pings: bool,
    #[serde(rename = "AppName", skip_serializing_if = "String::is_empty")]
    app_name: String,
}

#[derive(Deserialize)]
struct DerpServerInfo {
    #[serde(default)]
    _version: u8,
}

pub(crate) enum DerpEvent {
    Packet {
        _region: u16,
        src_key: [u8; 32],
        payload: Vec<u8>,
    },
    PeerGone {
        _region: u16,
        _peer_key: [u8; 32],
    },
}

#[derive(Clone)]
pub(crate) struct DerpSender {
    tx: mpsc::Sender<([u8; 32], Vec<u8>)>,
}

impl DerpSender {
    pub(crate) fn try_send(&self, dst_key: [u8; 32], pkt: Vec<u8>) -> bool {
        self.tx.try_send((dst_key, pkt)).is_ok()
    }

    #[cfg(test)]
    pub(crate) fn for_test(tx: mpsc::Sender<([u8; 32], Vec<u8>)>) -> Self {
        DerpSender { tx }
    }
}

async fn read_frame(stream: &mut PrefixedStream<BoxStream>) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let frame_type = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_DERP_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DERP frame exceeds maximum size",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok((frame_type, payload))
}

async fn write_frame<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    frame_type: u8,
    payload: &[u8],
) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DERP frame too big"))?;
    let mut hdr = [0u8; 5];
    hdr[0] = frame_type;
    hdr[1..5].copy_from_slice(&len.to_be_bytes());
    stream.write_all(&hdr).await?;
    stream.write_all(payload).await?;
    stream.flush().await
}

async fn handshake_derp(
    region: &DERPRegionMsg,
    node_priv: [u8; 32],
    node_pub: [u8; 32],
    link: &Arc<DialLink>,
) -> io::Result<PrefixedStream<BoxStream>> {
    let node = region
        .nodes
        .iter()
        .find(|n| !n.stun_only)
        .ok_or_else(|| io::Error::other("no non-STUN DERP node in region"))?;
    let port = if node.derp_port == 0 {
        443
    } else {
        node.derp_port
    };
    let dial_host = if !node.host_name.is_empty() {
        node.host_name.as_str()
    } else if !node.ipv4.is_empty() {
        node.ipv4.as_str()
    } else {
        node.ipv6.as_str()
    };
    let sni = if !node.host_name.is_empty() {
        node.host_name.as_str()
    } else {
        dial_host
    };
    let mut tls = link
        .connect_tls(
            dial_host,
            port,
            sni,
            vec!["http/1.1".to_string()],
            node.insecure_for_tests,
        )
        .await?;
    let req = format!(
        "GET /derp HTTP/1.1\r\nHost: {sni}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nDERP-Fast-Start: 1\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;
    let (status, _head, rest) = read_http_head(&mut tls).await?;
    if status != 101 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("DERP HTTP upgrade failed with {status}"),
        ));
    }
    let mut stream = PrefixedStream::new(rest, tls);

    let (ft, server_key_payload) = read_frame(&mut stream).await?;
    if ft != FRAME_SERVER_KEY
        || server_key_payload.len() < 40
        || !server_key_payload.starts_with(DERP_MAGIC)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DERP FrameServerKey greeting",
        ));
    }
    let mut server_pub = [0u8; 32];
    server_pub.copy_from_slice(
        server_key_payload
            .get(8..40)
            .ok_or_else(|| io::Error::other("short server key"))?,
    );

    let info_json = serde_json::to_vec(&DerpClientInfo {
        version: DERP_PROTOCOL_VERSION,
        can_ack_pings: true,
        app_name: "concord".to_string(),
    })
    .map_err(io::Error::other)?;
    let sealed = nacl_box_seal(&node_priv, &server_pub, &info_json);
    let mut client_info = Vec::with_capacity(32 + sealed.len());
    client_info.extend_from_slice(&node_pub);
    client_info.extend_from_slice(&sealed);
    write_frame(&mut stream, FRAME_CLIENT_INFO, &client_info).await?;

    let (ft, server_info_payload) = read_frame(&mut stream).await?;
    if ft != FRAME_SERVER_INFO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected FrameServerInfo, got {ft}"),
        ));
    }
    let server_info_bytes = nacl_box_open(&node_priv, &server_pub, &server_info_payload)?;
    let _: DerpServerInfo = serde_json::from_slice(&server_info_bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

    write_frame(&mut stream, FRAME_NOTE_PREFERRED, &[1]).await?;
    Ok(stream)
}

async fn pump_derp(
    stream: PrefixedStream<BoxStream>,
    region_id: u16,
    events_tx: mpsc::Sender<DerpEvent>,
    ready_sender: mpsc::Sender<(u16, DerpSender)>,
    tasks: &Tasks,
) -> io::Result<()> {
    let (out_tx, mut out_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(512);
    let _ = ready_sender
        .send((region_id, DerpSender { tx: out_tx }))
        .await;

    let (mut reader, mut writer) = tokio::io::split(stream);
    let (pong_tx, mut pong_rx) = mpsc::channel::<[u8; 8]>(16);
    let write_stop = CancellationToken::new();
    let write_handle = tasks.with_stop(write_stop.clone()).spawn(async move {
        loop {
            tokio::select! {
                Some(ping_bytes) = pong_rx.recv() => {
                    if write_frame(&mut writer, FRAME_PONG, &ping_bytes).await.is_err() {
                        break;
                    }
                }
                maybe_pkt = out_rx.recv() => {
                    let Some((dst_key, pkt)) = maybe_pkt else { break };
                    let mut buf = Vec::with_capacity(32 + pkt.len());
                    buf.extend_from_slice(&dst_key);
                    buf.extend_from_slice(&pkt);
                    if write_frame(&mut writer, FRAME_SEND_PACKET, &buf).await.is_err() {
                        break;
                    }
                }
                else => break,
            }
        }
    });

    let res = loop {
        let mut hdr = [0u8; 5];
        if let Err(err) = reader.read_exact(&mut hdr).await {
            break Err(err);
        }
        let ft = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len > MAX_DERP_FRAME {
            break Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DERP recv frame too large",
            ));
        }
        let mut payload = vec![0u8; len];
        if let Err(err) = reader.read_exact(&mut payload).await {
            break Err(err);
        }
        match ft {
            FRAME_RECV_PACKET => {
                if let Some((src, pkt)) = payload.split_first_chunk::<32>()
                    && events_tx
                        .send(DerpEvent::Packet {
                            _region: region_id,
                            src_key: *src,
                            payload: pkt.to_vec(),
                        })
                        .await
                        .is_err()
                {
                    break Ok(());
                }
            }
            FRAME_PEER_GONE => {
                if let Some((peer, _)) = payload.split_first_chunk::<32>() {
                    let _ = events_tx
                        .send(DerpEvent::PeerGone {
                            _region: region_id,
                            _peer_key: *peer,
                        })
                        .await;
                }
            }
            FRAME_PING => {
                if let Some((ping, _)) = payload.split_first_chunk::<8>() {
                    let _ = pong_tx.try_send(*ping);
                }
            }
            FRAME_KEEP_ALIVE => {}
            _ => {}
        }
    };

    write_stop.cancel();
    let _ = write_handle.await;
    res
}

pub(crate) async fn connect_and_run_region(
    region: DERPRegionMsg,
    node_priv: [u8; 32],
    node_pub: [u8; 32],
    link: Arc<DialLink>,
    events_tx: mpsc::Sender<DerpEvent>,
    ready_sender: mpsc::Sender<(u16, DerpSender)>,
    tasks: &Tasks,
) -> io::Result<()> {
    let stream = handshake_derp(&region, node_priv, node_pub, &link).await?;
    pump_derp(stream, region.region_id, events_tx, ready_sender, tasks).await
}

#[allow(
    clippy::too_many_arguments,
    reason = "Internal DERP coordinator helper forwarding shared channels"
)]
pub(crate) fn sync_derps(
    map: &DERPMapMsg,
    home_id: u16,
    node_priv: [u8; 32],
    link: &Arc<DialLink>,
    ev_tx: &mpsc::Sender<DerpEvent>,
    ready_tx: &mpsc::Sender<(u16, DerpSender)>,
    tasks: &Tasks,
    parent_stop: &CancellationToken,
    derp_stops: &mut HashMap<u16, CancellationToken>,
    retry_backoff: Duration,
) {
    let node_pub = curve25519_public(&node_priv);
    let target_id = if home_id != 0 {
        home_id
    } else {
        map.regions
            .values()
            .flatten()
            .find(|r| !r.avoid)
            .map(|r| r.region_id)
            .unwrap_or(0)
    };
    if target_id == 0 || derp_stops.contains_key(&target_id) {
        return;
    }
    let Some(region) = map
        .regions
        .values()
        .flatten()
        .find(|r| r.region_id == target_id)
        .cloned()
    else {
        return;
    };
    let link = link.clone();
    let ev_tx = ev_tx.clone();
    let ready_tx = ready_tx.clone();
    let region_stop = parent_stop.child_token();
    let region_tasks = tasks.with_stop(region_stop.clone());
    let task_stop = region_stop.clone();
    tasks.with_stop(region_stop.clone()).spawn(async move {
        loop {
            let _ = connect_and_run_region(
                region.clone(),
                node_priv,
                node_pub,
                link.clone(),
                ev_tx.clone(),
                ready_tx.clone(),
                &region_tasks,
            )
            .await;
            tokio::select! {
                () = task_stop.cancelled() => break,
                () = sleep(retry_backoff) => {}
            }
        }
    });
    derp_stops.insert(target_id, region_stop);
}

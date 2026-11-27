use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

pub(crate) const CURRENT_CAPABILITY_VERSION: u16 = 152;
pub(crate) const PRIVKEY_PREFIX: &str = "privkey:";
pub(crate) const MKEY_PREFIX: &str = "mkey:";
pub(crate) const NODEKEY_PREFIX: &str = "nodekey:";
pub(crate) const DISCOKEY_PREFIX: &str = "discokey:";

const NOISE_PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const NOISE_PROLOGUE_PREFIX: &[u8] = b"Tailscale Control Protocol v";
const MSG_INITIATION: u8 = 1;
const MSG_RESPONSE: u8 = 2;
const MSG_ERROR: u8 = 3;
const MSG_RECORD: u8 = 4;
const MAX_RECORD_FRAME: usize = 4096;
const RECORD_HDR_LEN: usize = 3;
const AEAD_TAG_LEN: usize = 16;
const MAX_RECORD_PLAINTEXT: usize = MAX_RECORD_FRAME - RECORD_HDR_LEN - AEAD_TAG_LEN;
const POLY1305_MASK26: u128 = (1 << 26) - 1;

pub(crate) fn random_curve25519_key() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    bytes
}

pub(crate) fn curve25519_public(priv_bytes: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*priv_bytes)).to_bytes()
}

pub(crate) fn format_prefixed_key(bytes: &[u8; 32], prefix: &str) -> String {
    format!("{prefix}{}", hex::encode(bytes))
}

pub(crate) fn parse_prefixed_key(text: &str, prefix: &str) -> io::Result<[u8; 32]> {
    let hex_str = text.strip_prefix(prefix).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("key missing prefix {prefix}"),
        )
    })?;
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(out)
}

#[inline]
fn qr(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32) {
    *a = a.wrapping_add(*b);
    *d = (*d ^ *a).rotate_left(16);
    *c = c.wrapping_add(*d);
    *b = (*b ^ *c).rotate_left(12);
    *a = a.wrapping_add(*b);
    *d = (*d ^ *a).rotate_left(8);
    *c = c.wrapping_add(*d);
    *b = (*b ^ *c).rotate_left(7);
}

fn salsa_core(init: &[u32; 16], add_init: bool) -> [u32; 16] {
    let [
        mut x0,
        mut x1,
        mut x2,
        mut x3,
        mut x4,
        mut x5,
        mut x6,
        mut x7,
        mut x8,
        mut x9,
        mut x10,
        mut x11,
        mut x12,
        mut x13,
        mut x14,
        mut x15,
    ] = *init;
    for _ in 0..10 {
        qr(&mut x0, &mut x4, &mut x8, &mut x12);
        qr(&mut x5, &mut x9, &mut x13, &mut x1);
        qr(&mut x10, &mut x14, &mut x2, &mut x6);
        qr(&mut x15, &mut x3, &mut x7, &mut x11);
        qr(&mut x0, &mut x1, &mut x2, &mut x3);
        qr(&mut x5, &mut x6, &mut x7, &mut x4);
        qr(&mut x10, &mut x11, &mut x8, &mut x9);
        qr(&mut x15, &mut x12, &mut x13, &mut x14);
    }
    let mut x = [
        x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15,
    ];
    if add_init {
        for (dst, src) in x.iter_mut().zip(init.iter()) {
            *dst = dst.wrapping_add(*src);
        }
    }
    x
}

fn le_u32(slice: &[u8]) -> u32 {
    let mut b = [0u8; 4];
    let n = slice.len().min(4);
    if let (Some(dst), Some(src)) = (b.get_mut(..n), slice.get(..n)) {
        dst.copy_from_slice(src);
    }
    u32::from_le_bytes(b)
}

fn salsa_init_state(key: &[u8; 32], nonce16: &[u8]) -> [u32; 16] {
    [
        0x6170_7865,
        le_u32(&key[0..4]),
        le_u32(&key[4..8]),
        le_u32(&key[8..12]),
        le_u32(&key[12..16]),
        0x3320_646e,
        le_u32(nonce16.get(0..4).unwrap_or(&[])),
        le_u32(nonce16.get(4..8).unwrap_or(&[])),
        le_u32(nonce16.get(8..12).unwrap_or(&[])),
        le_u32(nonce16.get(12..16).unwrap_or(&[])),
        0x7962_2d32,
        le_u32(&key[16..20]),
        le_u32(&key[20..24]),
        le_u32(&key[24..28]),
        le_u32(&key[28..32]),
        0x6b20_6574,
    ]
}

fn hsalsa20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let x = salsa_core(&salsa_init_state(key, nonce16), false);
    let words = [x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]];
    let mut out = [0u8; 32];
    for (idx, word) in words.iter().enumerate() {
        let start = idx * 4;
        if let Some(dst) = out.get_mut(start..start + 4) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
    }
    out
}

fn xsalsa20_stream_and_otk(key: &[u8; 32], nonce24: &[u8; 24], data: &mut [u8]) -> [u8; 32] {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let subkey = hsalsa20(key, &n16);

    let mut counter: u64 = 0;
    let mut offset: usize = 0;
    let mut otk = [0u8; 32];

    loop {
        let mut block_nonce = [0u8; 16];
        block_nonce[..8].copy_from_slice(&nonce24[16..24]);
        block_nonce[8..16].copy_from_slice(&counter.to_le_bytes());
        let state = salsa_core(&salsa_init_state(&subkey, &block_nonce), true);
        let mut block = [0u8; 64];
        for (idx, word) in state.iter().enumerate() {
            let start = idx * 4;
            if let Some(dst) = block.get_mut(start..start + 4) {
                dst.copy_from_slice(&word.to_le_bytes());
            }
        }
        let keystream = if counter == 0 {
            otk.copy_from_slice(&block[..32]);
            &block[32..]
        } else {
            &block[..]
        };
        for ks in keystream {
            let Some(byte) = data.get_mut(offset) else {
                return otk;
            };
            *byte ^= *ks;
            offset += 1;
        }
        if offset >= data.len() {
            return otk;
        }
        counter += 1;
    }
}

fn poly1305_tag(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r_full = u128::from_le_bytes(r_bytes);
    let r = [
        r_full & POLY1305_MASK26,
        (r_full >> 26) & POLY1305_MASK26,
        (r_full >> 52) & POLY1305_MASK26,
        (r_full >> 78) & POLY1305_MASK26,
        (r_full >> 104) & POLY1305_MASK26,
    ];
    let s = [r[0], r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
    let mut h = [0u128; 5];

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        if let Some(dst) = block.get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        if let Some(hibit) = block.get_mut(chunk.len()) {
            *hibit = 1;
        }
        let mut lo = [0u8; 16];
        lo.copy_from_slice(&block[..16]);
        let val = u128::from_le_bytes(lo);
        h[0] += val & POLY1305_MASK26;
        h[1] += (val >> 26) & POLY1305_MASK26;
        h[2] += (val >> 52) & POLY1305_MASK26;
        h[3] += (val >> 78) & POLY1305_MASK26;
        h[4] += (val >> 104) | (u128::from(block[16]) << 24);

        let mut d = [
            h[0] * r[0] + h[1] * s[4] + h[2] * s[3] + h[3] * s[2] + h[4] * s[1],
            h[0] * r[1] + h[1] * r[0] + h[2] * s[4] + h[3] * s[3] + h[4] * s[2],
            h[0] * r[2] + h[1] * r[1] + h[2] * r[0] + h[3] * s[4] + h[4] * s[3],
            h[0] * r[3] + h[1] * r[2] + h[2] * r[1] + h[3] * r[0] + h[4] * s[4],
            h[0] * r[4] + h[1] * r[3] + h[2] * r[2] + h[3] * r[1] + h[4] * r[0],
        ];
        let mut c = d[0] >> 26;
        h[0] = d[0] & POLY1305_MASK26;
        d[1] += c;
        c = d[1] >> 26;
        h[1] = d[1] & POLY1305_MASK26;
        d[2] += c;
        c = d[2] >> 26;
        h[2] = d[2] & POLY1305_MASK26;
        d[3] += c;
        c = d[3] >> 26;
        h[3] = d[3] & POLY1305_MASK26;
        d[4] += c;
        c = d[4] >> 26;
        h[4] = d[4] & POLY1305_MASK26;
        h[0] += c * 5;
        c = h[0] >> 26;
        h[0] &= POLY1305_MASK26;
        h[1] += c;
    }

    let mut c = h[1] >> 26;
    h[1] &= POLY1305_MASK26;
    h[2] += c;
    c = h[2] >> 26;
    h[2] &= POLY1305_MASK26;
    h[3] += c;
    c = h[3] >> 26;
    h[3] &= POLY1305_MASK26;
    h[4] += c;
    c = h[4] >> 26;
    h[4] &= POLY1305_MASK26;
    h[0] += c * 5;
    c = h[0] >> 26;
    h[0] &= POLY1305_MASK26;
    h[1] += c;

    let mut g = [0u128; 5];
    g[0] = h[0] + 5;
    c = g[0] >> 26;
    g[0] &= POLY1305_MASK26;
    g[1] = h[1] + c;
    c = g[1] >> 26;
    g[1] &= POLY1305_MASK26;
    g[2] = h[2] + c;
    c = g[2] >> 26;
    g[2] &= POLY1305_MASK26;
    g[3] = h[3] + c;
    c = g[3] >> 26;
    g[3] &= POLY1305_MASK26;
    let g4 = (h[4] + c).wrapping_sub(1 << 26);
    g[4] = g4;

    let mask = (g4 >> 127).wrapping_sub(1); // all 1s if h >= p
    for (hi, gi) in h.iter_mut().zip(g.iter()) {
        *hi = (*hi & !mask) | (*gi & mask);
    }

    let f = h[0] | (h[1] << 26) | (h[2] << 52) | (h[3] << 78) | (h[4] << 104);
    let mut s_key = [0u8; 16];
    s_key.copy_from_slice(&otk[16..32]);
    let tag = f.wrapping_add(u128::from_le_bytes(s_key));
    tag.to_le_bytes()
}

pub(crate) fn nacl_box_shared_key(my_priv: &[u8; 32], peer_pub: &[u8; 32]) -> [u8; 32] {
    let shared = StaticSecret::from(*my_priv)
        .diffie_hellman(&PublicKey::from(*peer_pub))
        .to_bytes();
    hsalsa20(&shared, &[0u8; 16])
}

pub(crate) fn nacl_box_seal_precomputed(shared: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    rand::rng().fill_bytes(&mut nonce);
    let mut body = plaintext.to_vec();
    let otk = xsalsa20_stream_and_otk(shared, &nonce, &mut body);
    let tag = poly1305_tag(&otk, &body);
    let mut out = Vec::with_capacity(24 + 16 + body.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&body);
    out
}

pub(crate) fn nacl_box_open_precomputed(shared: &[u8; 32], sealed: &[u8]) -> io::Result<Vec<u8>> {
    if sealed.len() < 24 + 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "nacl box frame too short",
        ));
    }
    let (nonce_slice, rest) = sealed.split_at(24);
    let (tag_slice, ciphertext) = rest.split_at(16);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(nonce_slice);
    let mut plain = ciphertext.to_vec();
    let otk = xsalsa20_stream_and_otk(shared, &nonce, &mut plain);
    let expected = poly1305_tag(&otk, ciphertext);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(tag_slice.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "nacl box authentication failed",
        ));
    }
    Ok(plain)
}

pub(crate) fn nacl_box_seal(my_priv: &[u8; 32], peer_pub: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let shared = nacl_box_shared_key(my_priv, peer_pub);
    nacl_box_seal_precomputed(&shared, plaintext)
}

pub(crate) fn nacl_box_open(
    my_priv: &[u8; 32],
    peer_pub: &[u8; 32],
    sealed: &[u8],
) -> io::Result<Vec<u8>> {
    let shared = nacl_box_shared_key(my_priv, peer_pub);
    nacl_box_open_precomputed(&shared, sealed)
}

fn blake2s_digest(chunks: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    for chunk in chunks {
        hasher.update(chunk);
    }
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = blake2s_digest(&[key]);
        k_block[..32].copy_from_slice(&digest);
    } else if let Some(dst) = k_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((ip, op), b) in ipad.iter_mut().zip(opad.iter_mut()).zip(k_block.iter()) {
        *ip ^= *b;
        *op ^= *b;
    }
    let inner = blake2s_digest(&[&ipad, data]);
    blake2s_digest(&[&opad, &inner])
}

fn hkdf_blake2s_two(salt: &[u8; 32], ikm: &[u8]) -> io::Result<([u8; 32], [u8; 32])> {
    let prk = hmac_blake2s(salt, ikm);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut msg2 = [0u8; 33];
    msg2[..32].copy_from_slice(&t1);
    msg2[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &msg2);
    Ok((t1, t2))
}

struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
}

impl SymmetricState {
    fn new() -> Self {
        let h = blake2s_digest(&[NOISE_PROTOCOL_NAME]);
        SymmetricState { ck: h, h }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = blake2s_digest(&[&self.h, data]);
    }

    fn mix_dh(&mut self, priv_key: &[u8; 32], pub_key: &[u8; 32]) -> io::Result<ChaCha20Poly1305> {
        let shared = StaticSecret::from(*priv_key)
            .diffie_hellman(&PublicKey::from(*pub_key))
            .to_bytes();
        let (next_ck, k) = hkdf_blake2s_two(&self.ck, &shared)?;
        self.ck = next_ck;
        Ok(ChaCha20Poly1305::new(&k.into()))
    }

    fn encrypt_and_hash(
        &mut self,
        cipher: &ChaCha20Poly1305,
        plaintext: &[u8],
    ) -> io::Result<Vec<u8>> {
        let nonce = Nonce::from_slice(&[0u8; 12]);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &self.h,
                },
            )
            .map_err(|_| io::Error::other("noise encrypt failed"))?;
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, cipher: &ChaCha20Poly1305, ciphertext: &[u8]) -> io::Result<()> {
        let nonce = Nonce::from_slice(&[0u8; 12]);
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &self.h,
                },
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "noise decrypt failed"))?;
        self.mix_hash(ciphertext);
        Ok(())
    }
}

pub(crate) struct ControlHandshake {
    sym: SymmetricState,
    machine_priv: [u8; 32],
    ephemeral_priv: [u8; 32],
}

impl ControlHandshake {
    pub(crate) fn start(
        machine_priv: [u8; 32],
        control_pub: [u8; 32],
        version: u16,
    ) -> io::Result<(String, Self)> {
        let mut sym = SymmetricState::new();
        let ver_text = version.to_string();
        let mut prologue = Vec::with_capacity(NOISE_PROLOGUE_PREFIX.len() + ver_text.len());
        prologue.extend_from_slice(NOISE_PROLOGUE_PREFIX);
        prologue.extend_from_slice(ver_text.as_bytes());
        sym.mix_hash(&prologue);
        sym.mix_hash(&control_pub);

        let eph_priv = random_curve25519_key();
        let eph_pub = curve25519_public(&eph_priv);
        sym.mix_hash(&eph_pub);
        let es = sym.mix_dh(&eph_priv, &control_pub)?;
        let machine_pub = curve25519_public(&machine_priv);
        let enc_machine = sym.encrypt_and_hash(&es, &machine_pub)?;
        let ss = sym.mix_dh(&machine_priv, &control_pub)?;
        let tag = sym.encrypt_and_hash(&ss, &[])?;

        let mut init = Vec::with_capacity(5 + 32 + 48 + 16);
        init.extend_from_slice(&version.to_be_bytes());
        init.push(MSG_INITIATION);
        init.extend_from_slice(&96u16.to_be_bytes());
        init.extend_from_slice(&eph_pub);
        init.extend_from_slice(&enc_machine);
        init.extend_from_slice(&tag);

        Ok((
            STANDARD.encode(&init),
            ControlHandshake {
                sym,
                machine_priv,
                ephemeral_priv: eph_priv,
            },
        ))
    }

    pub(crate) async fn finish<S>(mut self, mut stream: S) -> io::Result<NoiseStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut hdr = [0u8; RECORD_HDR_LEN];
        stream.read_exact(&mut hdr).await?;
        let msg_type = hdr[0];
        let msg_len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
        if msg_type == MSG_ERROR {
            let mut err_buf = vec![0u8; msg_len];
            stream.read_exact(&mut err_buf).await?;
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                String::from_utf8_lossy(&err_buf).into_owned(),
            ));
        }
        if msg_type != MSG_RESPONSE || msg_len != 48 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected control handshake response type={msg_type} len={msg_len}"),
            ));
        }
        let mut payload = [0u8; 48];
        stream.read_exact(&mut payload).await?;
        let mut control_eph = [0u8; 32];
        control_eph.copy_from_slice(&payload[..32]);
        self.sym.mix_hash(&control_eph);
        let _ = self.sym.mix_dh(&self.ephemeral_priv, &control_eph)?;
        let se = self.sym.mix_dh(&self.machine_priv, &control_eph)?;
        self.sym.decrypt_and_hash(&se, &payload[32..])?;
        let (k1, k2) = hkdf_blake2s_two(&self.sym.ck, &[])?;

        Ok(NoiseStream::new(
            stream,
            ChaCha20Poly1305::new(&k1.into()),
            ChaCha20Poly1305::new(&k2.into()),
        ))
    }
}

fn nonce_from_counter(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    n
}

enum RxPhase {
    Header {
        pos: usize,
        buf: [u8; RECORD_HDR_LEN],
    },
    Body {
        pos: usize,
        buf: Vec<u8>,
    },
    Plain {
        pos: usize,
        buf: Vec<u8>,
    },
}

enum TxPhase {
    Idle,
    Writing { pos: usize, buf: Vec<u8> },
}

pub(crate) struct NoiseStream<S> {
    inner: S,
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    tx_nonce: u64,
    rx_nonce: u64,
    tx_phase: TxPhase,
    rx_phase: RxPhase,
}

impl<S> NoiseStream<S> {
    fn new(inner: S, tx_cipher: ChaCha20Poly1305, rx_cipher: ChaCha20Poly1305) -> Self {
        NoiseStream {
            inner,
            tx_cipher,
            rx_cipher,
            tx_nonce: 0,
            rx_nonce: 0,
            tx_phase: TxPhase::Idle,
            rx_phase: RxPhase::Header {
                pos: 0,
                buf: [0u8; RECORD_HDR_LEN],
            },
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NoiseStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.rx_phase {
                RxPhase::Header { pos, buf } => {
                    let Some(dst) = buf.get_mut(*pos..) else {
                        return Poll::Ready(Err(io::Error::other("bad header offset")));
                    };
                    let mut read_buf = ReadBuf::new(dst);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {
                            let filled = read_buf.filled().len();
                            if filled == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            *pos += filled;
                            if *pos == RECORD_HDR_LEN {
                                if buf[0] != MSG_RECORD {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("unexpected noise frame type {}", buf[0]),
                                    )));
                                }
                                let ct_len = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
                                if ct_len > MAX_RECORD_FRAME - RECORD_HDR_LEN {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "oversized noise record",
                                    )));
                                }
                                this.rx_phase = RxPhase::Body {
                                    pos: 0,
                                    buf: vec![0u8; ct_len],
                                };
                            }
                        }
                    }
                }
                RxPhase::Body { pos, buf } => {
                    let Some(dst) = buf.get_mut(*pos..) else {
                        return Poll::Ready(Err(io::Error::other("bad body offset")));
                    };
                    let mut read_buf = ReadBuf::new(dst);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {
                            let filled = read_buf.filled().len();
                            if filled == 0 {
                                return Poll::Ready(Err(io::Error::from(
                                    io::ErrorKind::UnexpectedEof,
                                )));
                            }
                            *pos += filled;
                            if *pos == buf.len() {
                                let nonce = nonce_from_counter(this.rx_nonce);
                                this.rx_nonce += 1;
                                let plain = this
                                    .rx_cipher
                                    .decrypt(Nonce::from_slice(&nonce), buf.as_slice())
                                    .map_err(|_| {
                                        io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "noise record decrypt failed",
                                        )
                                    })?;
                                if plain.is_empty() {
                                    this.rx_phase = RxPhase::Header {
                                        pos: 0,
                                        buf: [0u8; RECORD_HDR_LEN],
                                    };
                                } else {
                                    this.rx_phase = RxPhase::Plain { pos: 0, buf: plain };
                                }
                            }
                        }
                    }
                }
                RxPhase::Plain { pos, buf } => {
                    let avail = buf.get(*pos..).unwrap_or(&[]);
                    let take = avail.len().min(out.remaining());
                    if let Some(chunk) = avail.get(..take) {
                        out.put_slice(chunk);
                    }
                    *pos += take;
                    if *pos == buf.len() {
                        this.rx_phase = RxPhase::Header {
                            pos: 0,
                            buf: [0u8; RECORD_HDR_LEN],
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoiseStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        loop {
            match &mut this.tx_phase {
                TxPhase::Idle => {
                    if data.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    let take = data.len().min(MAX_RECORD_PLAINTEXT);
                    let chunk = data.get(..take).unwrap_or(&[]);
                    let nonce = nonce_from_counter(this.tx_nonce);
                    this.tx_nonce += 1;
                    let ct = this
                        .tx_cipher
                        .encrypt(Nonce::from_slice(&nonce), chunk)
                        .map_err(|_| io::Error::other("noise encrypt failed"))?;
                    let mut frame = Vec::with_capacity(RECORD_HDR_LEN + ct.len());
                    frame.push(MSG_RECORD);
                    let len = u16::try_from(ct.len()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "frame too big")
                    })?;
                    frame.extend_from_slice(&len.to_be_bytes());
                    frame.extend_from_slice(&ct);
                    this.tx_phase = TxPhase::Writing { pos: 0, buf: frame };
                    match Self::flush_tx_buf(this, cx) {
                        Poll::Ready(Ok(())) => return Poll::Ready(Ok(take)),
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Ready(Ok(take)),
                    }
                }
                TxPhase::Writing { .. } => match Self::flush_tx_buf(this, cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                },
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match Self::flush_tx_buf(this, cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match Self::flush_tx_buf(this, cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncWrite + Unpin> NoiseStream<S> {
    fn flush_tx_buf(this: &mut Self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let TxPhase::Writing { pos, buf } = &mut this.tx_phase {
            while *pos < buf.len() {
                let slice = buf.get(*pos..).unwrap_or(&[]);
                match Pin::new(&mut this.inner).poll_write(cx, slice) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(n)) => *pos += n,
                }
            }
            this.tx_phase = TxPhase::Idle;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nacl_box_roundtrip_and_rfc_vector() {
        // Test NaCl crypto_box seal/open across two curve25519 keys.
        let alice_sk = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let bob_sk = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80,
            0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27,
            0xff, 0x88, 0xe0, 0xeb,
        ];
        let bob_pk = curve25519_public(&bob_sk);
        let alice_pk = curve25519_public(&alice_sk);
        let sealed = nacl_box_seal(&alice_sk, &bob_pk, b"hello tailscale derp & disco");
        let opened = nacl_box_open(&bob_sk, &alice_pk, &sealed).unwrap();
        assert_eq!(opened, b"hello tailscale derp & disco");
        let mut tampered = sealed.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xff;
        }
        assert!(nacl_box_open(&bob_sk, &alice_pk, &tampered).is_err());

        // RFC 8439 Section 2.5.2 Poly1305 test vector.
        let rfc_key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let tag = poly1305_tag(&rfc_key, b"Cryptographic Forum Research Group");
        assert_eq!(hex::encode(tag), "a8061dc1305136c6c22b8baf0c0127a9");
    }
}

//! The WireGuard app's side, for siboot's WireGuard server tests: boringtun
//! (Cloudflare's WireGuard, what SideStore's em_proxy runs on) as the client,
//! with SideStore.conf's keys, sending to 127.0.0.1:PORT.
//!
//! One command a line on stdin, one answer a line on stdout:
//!   ping MS          a UDP packet 10.7.0.10:40000 -> 10.7.0.1:40001 through the
//!                    tunnel, sent again every 300 ms until it comes back
//!                    swapped (10.7.0.1 -> 10.7.0.10, ports, payload and
//!                    checksums as they were): "ok MS" or "timeout"
//!   bulk N SIZE      N packets of SIZE bytes, up to 64 on their way at once:
//!                    "ok N MS" (how many came back, and how long it took)
//!   v6               an IPv6 packet, which has to be dropped: "dropped" or "back"
//!   restart          a new session from scratch (the app turned off and on)
//!   quit
//! args: port
use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::io::{BufRead, Write};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

const CLIENT_PRIVATE: &str = "AIIeeUDvk3NeAFJ9BWCQvPJize/9WZibMnGJ/0rt5k4=";
const SERVER_PUBLIC: &str = "kHDoekeYhBvfW9a9UQ+UCmpbG423eejTjcjW+DT+JF0=";
const HERE: [u8; 4] = [10, 7, 0, 10];
const THERE: [u8; 4] = [10, 7, 0, 1];

fn key(b64: &str) -> [u8; 32] {
    base64::engine::general_purpose::STANDARD.decode(b64).unwrap().try_into().unwrap()
}

fn tunn() -> Tunn {
    let index = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos() >> 8;
    Tunn::new(StaticSecret::from(key(CLIENT_PRIVATE)), PublicKey::from(key(SERVER_PUBLIC)), None, None, index, None)
}

fn sum(data: &[u8], mut acc: u32) -> u32 {
    for c in data.chunks(2) {
        acc += u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0));
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn udp4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let c = fold(sum(&p[..20], 0));
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    let c = udp_sum(&p);
    p[26..28].copy_from_slice(&c.to_be_bytes());
    p
}

fn udp_sum(p: &[u8]) -> u16 {
    let len = p.len() - 20;
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&p[12..20]);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(len as u16).to_be_bytes());
    let mut seg = p[20..].to_vec();
    seg[6] = 0;
    seg[7] = 0;
    fold(sum(&seg, sum(&pseudo, 0)))
}

/// The packet came back as siboot has to send it.
fn reflected(sent: &[u8], got: &[u8]) -> bool {
    let n = u16::from_be_bytes([got[2], got[3]]) as usize;
    if n != sent.len() || got.len() < n {
        return false;
    }
    let got = &got[..n];
    got[12..16] == sent[16..20] && got[16..20] == sent[12..16] && got[20..] == sent[20..]
        && fold(sum(&got[..20], 0)) == 0 && udp_sum(got) == u16::from_be_bytes([got[26], got[27]])
}

struct Peer {
    sock: UdpSocket,
    tun: Tunn,
    out: Vec<u8>,
    last_timers: Instant,
}

impl Peer {
    fn send_out(&mut self, b: &[u8]) {
        let _ = self.sock.send(b);
    }

    fn encap(&mut self, packet: &[u8]) {
        let mut out = vec![0u8; packet.len() + 200];
        match self.tun.encapsulate(packet, &mut out) {
            TunnResult::WriteToNetwork(b) => {
                let b = b.to_vec();
                self.send_out(&b)
            }
            TunnResult::Err(e) => eprintln!("wgpeer: encapsulate: {e:?}"),
            _ => {}
        }
    }

    /// Datagrams in until `until`, or until `enough` says so: the IPv4
    /// packets the tunnel gave out.
    fn pump(&mut self, until: Instant, enough: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let mut buf = vec![0u8; 65536];
        loop {
            if self.last_timers.elapsed() > Duration::from_millis(100) {
                self.last_timers = Instant::now();
                let mut out = vec![0u8; 2048];
                if let TunnResult::WriteToNetwork(b) = self.tun.update_timers(&mut out) {
                    let b = b.to_vec();
                    self.send_out(&b);
                }
            }
            let now = Instant::now();
            if now >= until {
                return false;
            }
            let wait = (until - now).min(Duration::from_millis(50));
            self.sock.set_read_timeout(Some(wait.max(Duration::from_millis(1)))).unwrap();
            let n = match self.sock.recv(&mut buf) {
                Ok(n) => n,
                Err(_) => continue,
            };
            let mut first = true;
            loop {
                let input: &[u8] = if first { &buf[..n] } else { &[] };
                let r = self.tun.decapsulate(None, input, &mut self.out);
                match r {
                    TunnResult::WriteToNetwork(b) => {
                        let b = b.to_vec();
                        let _ = self.sock.send(&b);
                    }
                    TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                        let p = p.to_vec();
                        if enough(&p) {
                            return true;
                        }
                        break;
                    }
                    TunnResult::Err(e) => {
                        eprintln!("wgpeer: decapsulate: {e:?}");
                        break;
                    }
                    TunnResult::Done => break,
                }
                first = false;
            }
        }
    }
}

fn main() {
    let port: u16 = std::env::args().nth(1).unwrap().parse().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.connect(("127.0.0.1", port)).unwrap();
    let mut peer = Peer { sock, tun: tunn(), out: vec![0u8; 65536], last_timers: Instant::now() };
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut seq: u32 = 0;
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let words: Vec<&str> = line.split_whitespace().collect();
        let answer = match words.as_slice() {
            ["ping", ms] => {
                let ms: u64 = ms.parse().unwrap();
                seq += 1;
                let payload = format!("siboot ping {seq}");
                let packet = udp4(HERE, THERE, 40000, 40001, payload.as_bytes());
                let started = Instant::now();
                let until = started + Duration::from_millis(ms);
                let mut back = false;
                while !back && Instant::now() < until {
                    peer.encap(&packet);
                    let next = (Instant::now() + Duration::from_millis(300)).min(until);
                    back = peer.pump(next, &mut |p| reflected(&packet, p));
                }
                if back { format!("ok {}", started.elapsed().as_millis()) } else { "timeout".to_string() }
            }
            ["bulk", n, size] => {
                let (n, size): (usize, usize) = (n.parse().unwrap(), size.parse().unwrap());
                let packets: Vec<Vec<u8>> = (0..n).map(|i| {
                    let mut payload = vec![(i % 251) as u8; size.saturating_sub(28)];
                    payload[..4].copy_from_slice(&(i as u32).to_be_bytes());
                    udp4(HERE, THERE, 40000, 40001, &payload)
                }).collect();
                let started = Instant::now();
                let mut came = vec![false; n];
                let (mut sent, mut got) = (0usize, 0usize);
                let deadline = started + Duration::from_secs(60);
                while got < n && Instant::now() < deadline {
                    while sent < n && sent - got < 64 {
                        let p = packets[sent].clone();
                        peer.encap(&p);
                        sent += 1;
                    }
                    let mut fresh = 0usize;
                    let ok = peer.pump(Instant::now() + Duration::from_millis(500), &mut |p| {
                        let i = u32::from_be_bytes([p[28], p[29], p[30], p[31]]) as usize;
                        if i < n && !came[i] && reflected(&packets[i], p) {
                            came[i] = true;
                            fresh += 1;
                        }
                        true
                    });
                    got += fresh;
                    if !ok && sent == n {
                        break;
                    }
                }
                format!("ok {} {}", got, started.elapsed().as_millis())
            }
            ["v6"] => {
                let mut p = vec![0u8; 48];
                p[0] = 0x60;
                p[4..6].copy_from_slice(&8u16.to_be_bytes());
                p[6] = 17;
                p[7] = 64;
                p[8] = 0xfd;
                p[23] = 1;
                p[24] = 0xfd;
                p[39] = 2;
                peer.encap(&p);
                let back = peer.pump(Instant::now() + Duration::from_millis(800), &mut |_| true);
                if back { "back".into() } else { "dropped".into() }
            }
            ["restart"] => {
                peer.tun = tunn();
                "ok".into()
            }
            ["quit"] => break,
            _ => format!("unknown {line}"),
        };
        writeln!(stdout, "{answer}").unwrap();
        stdout.flush().unwrap();
    }
}

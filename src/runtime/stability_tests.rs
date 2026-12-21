use super::*;
use std::future::poll_fn;
use std::sync::atomic::{AtomicUsize, Ordering};

const SOCKET_TIMEOUT_MS: i64 = 200;
const QUIET_MS: i64 = 300;

#[test]
fn healthy_tcp_stream_delivers_final_marker_after_silence() {
    let (mut client, mut owner) = connected_pair();
    owner.send(b"READY");
    let prefix_at = 2;
    assert_eq!(exchange(&mut client, &mut owner, prefix_at), None);
    client.expect_data(b"READY");

    let owner_resumes_at = expect_quiet(&mut client, &mut owner, prefix_at);
    owner.send(b"[DONE]");
    assert_eq!(exchange(&mut client, &mut owner, owner_resumes_at), None);
    client.expect_data(b"[DONE]");

    let client_resumes_at = expect_quiet(&mut client, &mut owner, owner_resumes_at);
    client.send(b"acknowledged");
    assert_eq!(exchange(&mut client, &mut owner, client_resumes_at), None);
    owner.expect_data(b"acknowledged");
}

#[test]
fn tcp_stream_expires_when_peer_stops_acknowledging() {
    let (mut client, _owner) = connected_pair();
    client.send(b"unacknowledged");
    client.poll(2);
    assert_eq!(client.socket().send_queue(), b"unacknowledged".len());

    // Black-hole all packets after the handshake; no application FIN or peer RST.
    client.poll(SOCKET_TIMEOUT_MS + 1);
    assert_eq!(client.socket().state(), State::Established);
    client.poll(SOCKET_TIMEOUT_MS + 2);
    assert_eq!(client.socket().state(), State::Closed);
}

#[test]
fn quiet_tcp_stream_expires_when_keepalive_goes_unanswered() {
    let (client, owner) = connected_pair();
    for mut endpoint in [client, owner] {
        // Drop traffic after the handshake without queuing any application bytes.
        let interval = endpoint
            .socket()
            .keep_alive()
            .expect("TCP keepalive")
            .total_millis() as i64;
        let probe_at = 1 + interval;
        endpoint.poll(probe_at);
        assert_eq!(endpoint.socket().send_queue(), 0);
        assert_eq!(endpoint.device.outgoing.len(), 1, "missing keepalive probe");
        assert!(!endpoint.sent_reset());

        let expires_at = 1 + SOCKET_TIMEOUT_MS;
        endpoint.poll(expires_at - 1);
        assert_eq!(endpoint.socket().state(), State::Established);
        endpoint.poll(expires_at);
        assert_eq!(endpoint.socket().state(), State::Closed);
        assert!(endpoint.sent_reset());
    }
}

#[tokio::test]
async fn idle_actor_does_not_wake_on_a_short_repeating_tick() {
    let (region, _relay) = derp::start_local_relay().await.unwrap();
    let (mut actor, handle) = Actor::new(PrivateKey::new(), region, None, None)
        .await
        .unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let run_polls = polls.clone();
    let run = tokio::spawn(async move {
        let mut run = std::pin::pin!(actor.run());
        poll_fn(|cx| {
            run_polls.fetch_add(1, Ordering::Relaxed);
            run.as_mut().poll(cx)
        })
        .await;
    });
    let idle_polls = tokio::time::timeout(Duration::from_secs(5), async {
        // The status reply proves the actor has started before measuring it.
        assert_eq!(handle.status().await.unwrap().active_tcp_connections, 0);
        let before = polls.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let idle_polls = polls.load(Ordering::Relaxed) - before;
        handle.close().await;
        run.await.unwrap();
        idle_polls
    })
    .await
    .expect("idle actor failed to start or shut down");
    assert!(
        idle_polls <= 20,
        "idle actor polled {idle_polls} times in 200 ms"
    );
}

fn expect_quiet(client: &mut TcpEndpoint, owner: &mut TcpEndpoint, since: i64) -> i64 {
    assert_eq!(
        client.socket().send_queue(),
        0,
        "client send queue not empty"
    );
    assert_eq!(owner.socket().send_queue(), 0, "owner send queue not empty");
    for silence in (10..=QUIET_MS).step_by(10) {
        let reset = exchange(client, owner, since + silence);
        assert!(
            reset.is_none()
                && client.socket().state() == State::Established
                && owner.socket().state() == State::Established,
            "healthy stream closed after {silence} ms of silence: first reset={reset:?}, client={:?}, owner={:?}",
            client.socket().state(),
            owner.socket().state(),
        );
    }
    since + QUIET_MS + 1
}

fn connected_pair() -> (TcpEndpoint, TcpEndpoint) {
    let mut client = TcpEndpoint::new(1);
    let mut owner = TcpEndpoint::new(2);
    let target = IpEndpoint::new(client.iface.ip_addrs()[0].address(), 4321);
    let listen = IpEndpoint::new(owner.iface.ip_addrs()[0].address(), 1234);
    owner
        .sockets
        .get_mut::<tcp::Socket>(owner.handle)
        .listen(listen)
        .unwrap();
    client
        .sockets
        .get_mut::<tcp::Socket>(client.handle)
        .connect(client.iface.context(), listen, target)
        .unwrap();
    assert_eq!(exchange(&mut client, &mut owner, 1), None);
    assert_eq!(client.socket().state(), State::Established);
    assert_eq!(owner.socket().state(), State::Established);
    (client, owner)
}

fn exchange(
    client: &mut TcpEndpoint,
    owner: &mut TcpEndpoint,
    millis: i64,
) -> Option<&'static str> {
    let mut first_reset = None;
    for _ in 0..16 {
        client.poll(millis);
        if first_reset.is_none() && client.sent_reset() {
            first_reset = Some("client");
        }
        owner.device.incoming.append(&mut client.device.outgoing);
        owner.poll(millis);
        if owner.device.outgoing.is_empty() {
            return first_reset;
        }
        if first_reset.is_none() && owner.sent_reset() {
            first_reset = Some("owner");
        }
        client.device.incoming.append(&mut owner.device.outgoing);
    }
    panic!("TCP exchange did not settle at {millis} ms");
}

struct TcpEndpoint {
    iface: Interface,
    device: PacketDevice,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
}

impl TcpEndpoint {
    fn new(host: u16) -> Self {
        let mut device = PacketDevice::default();
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::from_millis(0),
        );
        iface.update_ip_addrs(|ips| {
            let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host);
            ips.push(IpCidr::new(address.into(), 64)).unwrap();
        });
        let mut socket = new_socket();
        // Shorten both timers without changing their relationship or enabling keepalive.
        let timeout = socket
            .timeout()
            .expect("runtime TCP timeout")
            .total_millis();
        let fixture_timeout = SOCKET_TIMEOUT_MS as u64;
        socket.set_timeout(Some(smoltcp::time::Duration::from_millis(fixture_timeout)));
        if let Some(keep_alive) = socket.keep_alive() {
            let interval = (keep_alive.total_millis() * fixture_timeout / timeout).max(1);
            socket.set_keep_alive(Some(smoltcp::time::Duration::from_millis(interval)));
        }
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        Self {
            iface,
            device,
            sockets,
            handle,
        }
    }

    fn poll(&mut self, millis: i64) {
        self.iface.poll(
            SmolInstant::from_millis(millis),
            &mut self.device,
            &mut self.sockets,
        );
    }

    fn socket(&self) -> &tcp::Socket<'static> {
        self.sockets.get(self.handle)
    }

    fn send(&mut self, bytes: &[u8]) {
        assert_eq!(
            self.sockets
                .get_mut::<tcp::Socket>(self.handle)
                .send_slice(bytes)
                .unwrap(),
            bytes.len()
        );
    }

    fn expect_data(&mut self, expected: &[u8]) {
        let mut received = vec![0; expected.len()];
        let bytes = self
            .sockets
            .get_mut::<tcp::Socket>(self.handle)
            .recv_slice(&mut received)
            .unwrap();
        assert_eq!(bytes, expected.len());
        assert_eq!(received, expected);
    }

    fn sent_reset(&self) -> bool {
        self.device.outgoing.iter().any(|packet| {
            Ipv6Packet::new_checked(packet.as_slice()).is_ok_and(|ip| {
                ip.next_header() == IpProtocol::Tcp
                    && TcpPacket::new_checked(ip.payload()).is_ok_and(|tcp| tcp.rst())
            })
        })
    }
}

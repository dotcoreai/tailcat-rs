use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SOCKET_TIMEOUT_MS: i64 = 200;
const QUIET_MS: i64 = 300;
// WireGuard repeats an unanswered handshake after 5 s, which would hide a lost one.
const BEFORE_HANDSHAKE_RETRY: Duration = Duration::from_secs(4);
const HANDSHAKE_INITIATION: &[u8] = &[1, 0, 0, 0];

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
async fn first_syn_survives_full_advertisement_and_path_switch() {
    let (region, _relay) = derp::start_local_relay().await.unwrap();
    let (mut owner, _handle) = Actor::new(
        PrivateKey::new(),
        region,
        Some(ServerConfig::default()),
        None,
    )
    .await
    .unwrap();
    let client = PrivateKey::new();
    owner.add_peer(client.public(), client.disco_public());
    let (listener, _incoming) = mpsc::channel(1);
    owner.listeners.insert((false, 1234), listener);
    let earlier = SocketAddr::from(([127, 0, 0, 1], 12345));
    let selected = SocketAddr::from(([127, 0, 0, 1], 20000));

    let mut ping = [0; 14];
    ping[0] = 1;
    let ping = seal_disco(&client, &owner.key.disco_public(), &ping).unwrap();
    owner.udp_packet(&ping, earlier).await;
    confirm_probed_endpoint(&mut owner, &client, earlier).await;

    let announced = (0..MAX_CANDIDATES as u16)
        .map(|offset| SocketAddr::new(selected.ip(), selected.port() + offset));
    announce_endpoints(&mut owner, &client, announced).await;
    confirm_probed_endpoint(&mut owner, &client, selected).await;

    let client_addr = protocol::tc_addr_for_key(&client.public());
    let syn = super::tests::syn_packet(client_addr, owner.local, 4321);
    let encrypted = first_tunnel_data(&mut owner, &client, &syn);
    owner.udp_packet(&encrypted, earlier).await;

    assert_eq!(
        owner.links.len(),
        1,
        "the first SYN must reach the listener"
    );
    let link = &owner.links[0];
    assert_eq!(link.flow.1, IpEndpoint::new(client_addr.into(), 4321));
    let now = owner.socket_time();
    owner.iface.poll(now, &mut owner.device, &mut owner.sockets);
    assert_eq!(
        owner.sockets.get::<tcp::Socket>(link.socket).state(),
        State::SynReceived
    );
}

#[tokio::test]
async fn relay_announcement_withdraws_previous_probe_targets() {
    let (region, _relay) = derp::start_local_relay().await.unwrap();
    let (mut owner, _handle) = Actor::new(PrivateKey::new(), region, None, None)
        .await
        .unwrap();
    let client = PrivateKey::new();
    owner.add_peer(client.public(), client.disco_public());
    let earlier = SocketAddr::from(([127, 0, 0, 1], 20000));
    let latest = SocketAddr::from(([127, 0, 0, 1], 20001));

    for announced in [Some(earlier), Some(latest), None] {
        announce_endpoints(&mut owner, &client, announced).await;
        owner.probes.clear();
        owner.advertise().await;
        let probed = owner
            .probes
            .values()
            .map(|(_, addr, _)| *addr)
            .collect::<Vec<_>>();
        assert_eq!(probed, announced.into_iter().collect::<Vec<_>>());
    }
}

#[tokio::test]
async fn blocked_tcp_writer_resumes_without_starving_another_link() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let owner = Server::start(ServerConfig {
            region: Some(region),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut listener = owner.listen("tcp", 1234).await.unwrap();
        let client = Client::connect(&owner.tailcat_addr(), None, None)
            .await
            .unwrap();
        let mut writer = client.dial_tcp_port(listener.port()).await.unwrap();
        let AcceptedConnection::Tcp(mut reader) = listener.accept().await.unwrap() else {
            panic!("expected the bulk TCP connection");
        };
        writer.write_all(b"ready").await.unwrap();
        let mut ready = [0; 5];
        reader.read_exact(&mut ready).await.unwrap();
        assert_eq!(&ready, b"ready");

        // The unread data exceeds the combined pipe and TCP buffer capacity.
        let payload: Vec<u8> = (0..5 * BUFFER_SIZE).map(|n| (n % 251) as u8).collect();
        let mut bulk = std::pin::pin!(async {
            writer.write_all(&payload).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        assert!(futures_util::poll!(bulk.as_mut()).is_pending());

        tokio::select! {
            () = &mut bulk => panic!("bulk write completed while the receiver was blocked"),
            () = async {
                let mut second = client.dial_tcp_port(listener.port()).await.unwrap();
                let AcceptedConnection::Tcp(mut second_peer) = listener.accept().await.unwrap() else {
                    panic!("expected the second TCP connection");
                };
                second_peer.write_all(b"served").await.unwrap();
                let mut reply = [0; 6];
                second.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"served");
            } => {}
        }

        let mut received = Vec::new();
        let ((), count) = tokio::join!(bulk, reader.read_to_end(&mut received));
        assert_eq!(count.unwrap(), payload.len());
        assert!(received == payload, "resumed bulk transfer changed the payload");
    })
    .await
    .expect("TCP links did not make progress");
}

#[tokio::test]
async fn abandoning_a_pending_dial_wakes_the_packet_actor() {
    struct WakeCount(AtomicUsize);
    impl std::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let (region, _relay) = derp::start_local_relay().await.unwrap();
    let (mut actor, _handle) = Actor::new(PrivateKey::new(), region, None, None)
        .await
        .unwrap();
    let (result, reply) = oneshot::channel();
    let target = SocketAddr::from((Ipv6Addr::LOCALHOST, 1234));
    actor.command(Command::Dial { target, result }).await;

    let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = std::task::Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let mut poll = |actor: &mut Actor| {
        Actor::poll_links(
            &mut actor.links,
            &mut actor.sockets,
            &actor.peers,
            &actor.cancel,
            &mut cx,
        )
    };
    assert!(poll(&mut actor).is_pending());
    assert_eq!(actor.links.len(), 1);
    drop(reply);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut actor).is_ready());
    actor.tick().await;
    assert!(poll(&mut actor).is_ready());
    assert!(actor.links.is_empty());
}

#[tokio::test]
async fn tcp_and_udp_deadlines_expire_without_new_input() {
    let (region, _relay) = derp::start_local_relay().await.unwrap();
    let (mut actor, handle) = Actor::new(
        PrivateKey::new(),
        region,
        Some(ServerConfig {
            udp_idle_timeout: Some(Duration::from_millis(50)),
            ..Default::default()
        }),
        None,
    )
    .await
    .unwrap();
    tokio::time::pause();
    let (endpoint, _other_end) = connected_pair();
    let flow = (
        endpoint.socket().local_endpoint().unwrap(),
        endpoint.socket().remote_endpoint().unwrap(),
    );
    let (mut app, pipe) = tokio::io::duplex(BUFFER_SIZE);
    actor.start = Instant::now() - Duration::from_millis(1);
    actor.iface = endpoint.iface;
    actor.sockets = endpoint.sockets;
    actor.device = endpoint.device;
    actor.links.push(Link {
        socket: endpoint.handle,
        flow,
        pipe,
        app: None,
        connected: None,
        handler: None,
        write_closed: false,
        read_closed: false,
        started: Instant::now(),
    });
    let udp = actor.new_udp_flow((
        SocketAddr::new(actor.local.into(), 1235),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 1236)),
    ));
    let run = tokio::spawn(actor.run());
    let start = Instant::now();
    assert_eq!(handle.status().await.unwrap().active_tcp_connections, 1);
    let expiry = tokio::time::timeout(Duration::from_millis(51), udp.recv())
        .await
        .expect("idle UDP flow was not reclaimed")
        .unwrap_err();
    assert_eq!(expiry.to_string(), "UDP flow is closed");
    assert_eq!(handle.status().await.unwrap().active_tcp_connections, 1);

    let mut byte = [0];
    let expiry = start + Duration::from_millis(SOCKET_TIMEOUT_MS as u64 + 1);
    let read = tokio::time::timeout_at(expiry, app.read(&mut byte))
        .await
        .expect("unanswered TCP keepalive did not yield application EOF");
    assert_eq!(read.unwrap(), 0);
    assert_eq!(handle.status().await.unwrap().active_tcp_connections, 0);
    handle.close().await;
    run.await.unwrap();
}

#[tokio::test]
async fn closing_an_actor_releases_its_handler_and_allows_reconnection() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (region, _relay) = derp::start_local_relay().await.unwrap();
        let (entered, running) = oneshot::channel();
        let (alive, stopped) = oneshot::channel::<()>();
        let controls = std::sync::Mutex::new(Some((entered, alive)));
        let handler: TcpHandler = Arc::new(move |stream| {
            let (entered, alive) = controls.lock().unwrap().take().unwrap();
            Box::pin(async move {
                let _while_running = (stream, alive);
                entered.send(()).unwrap();
                std::future::pending().await
            })
        });
        let config = ServerConfig {
            region: Some(region),
            key: Some(PrivateKey::new()),
            disable_preshared_key: true,
            ..Default::default()
        };
        let owner = Server::start(ServerConfig {
            on_tcp: Some(Arc::new(move |_| Some(handler.clone()))),
            ..config.clone()
        })
        .await
        .unwrap();
        let address = owner.tailcat_addr();
        let client = Client::connect(&address, None, None).await.unwrap();
        let _stream = client.dial_tcp_port(1234).await.unwrap();
        running.await.unwrap();
        owner.close().await;
        owner.handle.commands.closed().await;
        assert!(stopped.await.is_err(), "the old handler is still running");
        client.close().await;
        client.handle.commands.closed().await;

        let replacement = Server::start(config).await.unwrap();
        assert!(replacement.tailcat_addr() == address);
        let mut listener = replacement.listen("tcp", 1234).await.unwrap();
        let client = Client::connect(&address, None, None).await.unwrap();
        let mut stream = client.dial_tcp_port(1234).await.unwrap();
        let AcceptedConnection::Tcp(mut peer) = listener.accept().await.unwrap() else {
            panic!("expected the replacement TCP connection");
        };
        peer.write_all(b"recovered").await.unwrap();
        let mut reply = [0; 9];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"recovered");
    })
    .await
    .expect("closing the old actors or reconnecting stalled");
}

#[tokio::test]
async fn restarted_server_is_reachable_through_a_client_that_stayed_open() {
    let (region, _relay) = derp::start_local_relay().await.unwrap();
    let config = ServerConfig {
        key: Some(PrivateKey::new()),
        preshared_key: Some([7; 32]),
        region: Some(region),
        ..Default::default()
    };
    let server = Server::start(config.clone()).await.unwrap();
    let mut listener = server.listen("tcp", 1234).await.unwrap();
    let client = Client::connect(&server.tailcat_addr(), None, None)
        .await
        .unwrap();
    let mut streams = open_stream(&client, &mut listener).await;
    exchange_bytes(&mut streams).await;
    // Without a direct path before the restart, there is no stale one after it.
    wait_for_direct_path(&client).await;
    server.close().await;
    server.handle.commands.closed().await;

    let restarted = Server::start(config).await.unwrap();
    let mut listener = restarted.listen("tcp", 1234).await.unwrap();
    tokio::time::timeout(BEFORE_HANDSHAKE_RETRY, async {
        client.ping().await.unwrap();
        let mut streams = open_stream(&client, &mut listener).await;
        exchange_bytes(&mut streams).await;
    })
    .await
    .expect("the open client did not reach the restarted server in time");
}

#[tokio::test]
async fn registering_a_client_starts_a_single_handshake() {
    let (mut owner, client, _server, _client, _relay) = actor_pair().await;
    let client_key = client.key.public();
    let (outgoing, mut sent) = mpsc::channel(32);
    owner.relay.outgoing = outgoing;

    let mut meow = b"meow\x01".to_vec();
    meow.extend_from_slice(&client_key);
    meow.extend_from_slice(&client.key.disco_public());
    for _ in 0..3 {
        owner.incoming(client_key, meow.clone(), None).await;
    }

    let sent = std::iter::from_fn(|| sent.try_recv().ok()).collect::<Vec<_>>();
    let count = |prefix: &[u8]| sent.iter().filter(|(_, p)| p.starts_with(prefix)).count();
    assert_eq!(count(b"meow\x02"), 3);
    assert_eq!(count(HANDSHAKE_INITIATION), 1);
}

#[tokio::test]
async fn simultaneous_handshakes_leave_a_working_tunnel() {
    let (mut owner, mut client, server, dialer, _relay) = actor_pair().await;
    let owner_key = owner.key.public();
    let client_key = client.key.public();
    owner.add_peer(client_key, client.key.disco_public());

    // Neither actor runs yet, so each one starts before seeing the other's initiation.
    owner.start_handshake(client_key).await;
    client.start_handshake(owner_key).await;
    for (actor, peer) in [(&mut owner, client_key), (&mut client, owner_key)] {
        let mut buf = [0; 256];
        let tunnel = &mut actor.peers.get_mut(&peer).unwrap().tunnel;
        assert!(
            matches!(
                tunnel.format_handshake_initiation(&mut buf, false),
                TunnResult::Done
            ),
            "the handshake is not in progress"
        );
    }

    drive_while(&mut owner, &mut client, async {
        let mut listener = server.listen("tcp", 1234).await.unwrap();
        let mut streams = open_stream(&dialer, &mut listener).await;
        exchange_bytes(&mut streams).await;
    })
    .await;
}

#[tokio::test]
async fn relayed_handshake_keeps_streams_and_restores_a_healthy_direct_path() {
    let (mut owner, mut client, server, dialer, _relay) = actor_pair().await;
    let owner_key = owner.key.public();
    let client_key = client.key.public();
    let mut streams = drive_while(&mut owner, &mut client, async {
        dialer.ping().await.unwrap();
        let mut listener = server.listen("tcp", 1234).await.unwrap();
        let mut streams = open_stream(&dialer, &mut listener).await;
        exchange_bytes(&mut streams).await;
        wait_for_direct_path(&dialer).await;
        streams
    })
    .await;

    let mut buf = [0; 256];
    let tunnel = &mut owner.peers.get_mut(&client_key).unwrap().tunnel;
    let TunnResult::WriteToNetwork(initiation) = tunnel.format_handshake_initiation(&mut buf, true)
    else {
        panic!("expected a handshake initiation");
    };
    client.incoming(owner_key, initiation.to_vec(), None).await;
    assert_eq!(client.peers[&owner_key].direct, None);

    // Only the recheck can restore the path here, not a periodic advertisement.
    owner.last_advertise = Instant::now();
    client.last_advertise = Instant::now();
    drive_while(&mut owner, &mut client, async {
        exchange_bytes(&mut streams).await;
        wait_for_direct_path(&dialer).await;
        exchange_bytes(&mut streams).await;
    })
    .await;

    // A replayed initiation is not accepted, so it cannot disturb the path.
    let direct = client.peers[&owner_key].direct;
    client.incoming(owner_key, initiation.to_vec(), None).await;
    assert_eq!(client.peers[&owner_key].direct, direct);
}

#[tokio::test]
async fn idle_actor_does_not_wake_on_a_short_repeating_tick() {
    let (region, _relay) = derp::start_local_relay().await.unwrap();
    let (actor, handle) = Actor::new(PrivateKey::new(), region, None, None)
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

/// Two actors on one relay that do not run yet, and the handles that command them.
async fn actor_pair() -> (Actor, Actor, Server, Client, derp::LocalRelayGuard) {
    let (region, relay) = derp::start_local_relay().await.unwrap();
    let key = PrivateKey::new();
    let info = ConnInfo {
        server_public: key.public(),
        server_disco_public: Some(key.disco_public()),
        ..Default::default()
    };
    let (owner, handle) = Actor::new(key, region.clone(), Some(ServerConfig::default()), None)
        .await
        .unwrap();
    let server = Server {
        handle,
        info: info.clone(),
    };
    let (client, handle) = Actor::new(PrivateKey::new(), region, None, Some(info))
        .await
        .unwrap();
    let dialer = Client {
        handle,
        public_key: client.key.public(),
        server_addr: owner.local,
    };
    (owner, client, server, dialer, relay)
}

/// Runs both actors until the work completes, then hands them back for inspection.
async fn drive_while<T>(owner: &mut Actor, client: &mut Actor, work: impl Future<Output = T>) -> T {
    tokio::time::timeout(BEFORE_HANDSHAKE_RETRY, async {
        tokio::select! {
            () = owner.drive() => panic!("the owner stopped"),
            () = client.drive() => panic!("the client stopped"),
            output = work => output,
        }
    })
    .await
    .expect("the tunnel did not make progress")
}

async fn open_stream(client: &Client, listener: &mut Listener) -> (DuplexStream, DuplexStream) {
    let dialed = client.dial_tcp_port(listener.port()).await.unwrap();
    let AcceptedConnection::Tcp(accepted) = listener.accept().await.unwrap() else {
        panic!("expected a TCP connection");
    };
    (dialed, accepted)
}

async fn exchange_bytes((dialed, accepted): &mut (DuplexStream, DuplexStream)) {
    let mut received = [0; 4];
    dialed.write_all(b"ping").await.unwrap();
    accepted.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"ping");
    accepted.write_all(b"pong").await.unwrap();
    dialed.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"pong");
}

async fn wait_for_direct_path(client: &Client) {
    tokio::time::timeout(Duration::from_secs(15), async {
        while client.status().await.unwrap().peers[0]
            .direct_endpoint
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the client did not find a direct path");
}

async fn announce_endpoints(
    owner: &mut Actor,
    client: &PrivateKey,
    endpoints: impl IntoIterator<Item = SocketAddr>,
) {
    let mut advertisement = vec![3, 0];
    for endpoint in endpoints {
        advertisement.extend_from_slice(&ip16(endpoint.ip()));
        advertisement.extend_from_slice(&endpoint.port().to_be_bytes());
    }
    let advertisement = seal_disco(client, &owner.key.disco_public(), &advertisement).unwrap();
    owner.incoming(client.public(), advertisement, None).await;
}

async fn confirm_probed_endpoint(owner: &mut Actor, client: &PrivateKey, addr: SocketAddr) {
    let client_key = client.public();
    let txid = owner
        .probes
        .iter()
        .find_map(|(txid, (key, endpoint, _))| {
            (*key == client_key && *endpoint == addr).then_some(*txid)
        })
        .expect("endpoint was not probed");
    let mut pong = vec![2, 0];
    pong.extend_from_slice(&txid);
    pong.extend_from_slice(&[0; 18]);
    let pong = seal_disco(client, &owner.key.disco_public(), &pong).unwrap();
    owner.udp_packet(&pong, addr).await;
    assert_eq!(
        owner.peers[&client_key].direct.map(|(addr, _)| addr),
        Some(addr)
    );
}

fn first_tunnel_data(owner: &mut Actor, client: &PrivateKey, packet: &[u8]) -> Vec<u8> {
    let mut initiator = Tunn::new(
        client.0.into(),
        owner.key.public().into(),
        None,
        None,
        1,
        None,
    );
    let responder = &mut owner.peers.get_mut(&client.public()).unwrap().tunnel;
    let mut client_buf = [0; 256];
    let mut owner_buf = [0; 256];

    let TunnResult::WriteToNetwork(initiation) = initiator.encapsulate(packet, &mut client_buf)
    else {
        panic!("expected a handshake initiation for the queued packet");
    };
    let TunnResult::WriteToNetwork(response) =
        responder.decapsulate(None, initiation, &mut owner_buf)
    else {
        panic!("expected a handshake response");
    };
    assert!(matches!(
        initiator.decapsulate(None, response, &mut client_buf),
        TunnResult::WriteToNetwork(_)
    ));
    let TunnResult::WriteToNetwork(data) = initiator.decapsulate(None, &[], &mut client_buf) else {
        panic!("expected the queued packet after the handshake");
    };
    data.to_vec()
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

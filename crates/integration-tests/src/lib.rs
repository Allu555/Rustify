#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use remotedesk_common::{
        encode_frame, hash_password, try_decode_frame, AuthPayload, AuthRateLimiter,
        DeviceIdentity, InputEvent, SessionMessage, SignalingMessage,
    };
    use remotedesk_core::capture::SyntheticCapturer;
    use remotedesk_core::input::NoopInjector;
    use remotedesk_core::session::{
        host_handshake_and_auth, run_host_session, viewer_handshake_and_auth, ConsentDecision,
        HostAuthPolicy, HostSessionParams, MultiCodecDecoder,
    };
    use remotedesk_core::transport::{
        discover_external_addr, RelayChannel, SignalingClient,
    };
    use remotedesk_server::{start_server, ServerConfig};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::{mpsc, Mutex, RwLock};

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn full_loopback_server_host_viewer_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stun_port = {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            s.local_addr().expect("addr").port()
        };
        let stun_addr: SocketAddr = format!("127.0.0.1:{stun_port}").parse().expect("parse");

        let cfg = ServerConfig {
            bind_addr: "127.0.0.1:0".parse().expect("bind"),
            stun_addr,
            db_path: dir.path().join("server.db"),
            ..Default::default()
        };

        let (server_addr, server_handle) = start_server(cfg).await.expect("start server");
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Verify STUN discovery works against the live server
        let observed = discover_external_addr(stun_addr).await.expect("stun");
        assert!(observed.ip().is_loopback());

        let host_id = DeviceIdentity::generate();
        let viewer_id = DeviceIdentity::generate();
        let pw_hash = hash_password("integration-secret").expect("argon2id");

        let mut host_sig = SignalingClient::connect_and_register(server_addr, Some(stun_addr), &host_id)
            .await
            .expect("host register");
        let mut viewer_sig =
            SignalingClient::connect_and_register(server_addr, Some(stun_addr), &viewer_id)
                .await
                .expect("viewer register");

        // Wait for RegisterAcks
        let _ = tokio::time::timeout(Duration::from_secs(2), host_sig.incoming_rx.recv())
            .await
            .expect("host ack");
        let _ = tokio::time::timeout(Duration::from_secs(2), viewer_sig.incoming_rx.recv())
            .await
            .expect("viewer ack");

        // Viewer initiates ConnectRequest
        let session_id = 9999u64;
        let req = SignalingClient::build_connect_request(
            &viewer_id,
            host_id.device_id(),
            session_id,
            vec![],
        );
        viewer_sig.send(req).await.expect("send connect req");

        // Host receives IncomingConnection and replies ConnectResponse
        let incoming = tokio::time::timeout(Duration::from_secs(3), host_sig.incoming_rx.recv())
            .await
            .expect("incoming timeout")
            .expect("incoming msg");
        assert!(matches!(
            incoming,
            SignalingMessage::IncomingConnection { .. }
        ));
        host_sig
            .send(SignalingMessage::ConnectResponse {
                session_id,
                from_device: host_id.device_id(),
                target_device: viewer_id.device_id(),
                accepted: true,
                host_addrs: vec![],
                use_relay: true,
            })
            .await
            .expect("connect response");

        // Viewer receives PeerEndpoints
        let endpoints = tokio::time::timeout(Duration::from_secs(3), viewer_sig.incoming_rx.recv())
            .await
            .expect("endpoints timeout")
            .expect("endpoints msg");
        assert!(matches!(endpoints, SignalingMessage::PeerEndpoints { .. }));

        // Wire relay packet pumps for host and viewer
        let (h_pkt_tx, h_pkt_rx) = mpsc::channel::<Vec<u8>>(64);
        let (v_pkt_tx, v_pkt_rx) = mpsc::channel::<Vec<u8>>(64);

        let host_sender = host_sig.sender();
        let viewer_sender = viewer_sig.sender();

        let host_pump = tokio::spawn(async move {
            while let Some(msg) = host_sig.incoming_rx.recv().await {
                if let SignalingMessage::RelayPacket { ciphertext, .. } = msg {
                    if h_pkt_tx.send(ciphertext).await.is_err() {
                        break;
                    }
                }
            }
        });
        let viewer_pump = tokio::spawn(async move {
            while let Some(msg) = viewer_sig.incoming_rx.recv().await {
                if let SignalingMessage::RelayPacket { ciphertext, .. } = msg {
                    if v_pkt_tx.send(ciphertext).await.is_err() {
                        break;
                    }
                }
            }
        });

        let mut host_chan = RelayChannel::new(
            session_id,
            host_id.device_id(),
            viewer_id.device_id(),
            host_sender,
            h_pkt_rx,
        );
        let mut viewer_chan = RelayChannel::new(
            session_id,
            viewer_id.device_id(),
            host_id.device_id(),
            viewer_sender,
            v_pkt_rx,
        );

        let rl = Arc::new(Mutex::new(AuthRateLimiter::default()));
        let policy = HostAuthPolicy {
            unattended_password_hash: Some(pw_hash),
            one_time_password: None,
        };
        let host_id_clone = host_id.clone();

        let host_task = tokio::spawn(async move {
            let (cipher, _pid, _pk, perms) = host_handshake_and_auth(
                &mut host_chan,
                &host_id_clone,
                &policy,
                &rl,
                vec![],
                |_id, _pk, _name| ConsentDecision::Decline,
            )
            .await
            .expect("host auth");

            let (ctrl_tx, ctrl_rx) = mpsc::channel(32);
            let (ev_tx, _ev_rx) = mpsc::channel(32);
            let _ = ctrl_tx;
            let _ = run_host_session(
                host_chan,
                cipher,
                Box::new(SyntheticCapturer::new(128, 72)),
                Box::new(NoopInjector),
                HostSessionParams {
                    permissions: Arc::new(RwLock::new(perms)),
                    use_h264: false,
                    control_rx: ctrl_rx,
                    event_tx: ev_tx,
                },
            )
            .await;
        });

        let (mut v_cipher, host_pk, _perms, _mons) = viewer_handshake_and_auth(
            &mut viewer_chan,
            &viewer_id,
            host_id.device_id(),
            AuthPayload::PasswordAuth {
                password: "integration-secret".into(),
            },
        )
        .await
        .expect("viewer auth");
        assert_eq!(host_pk, host_id.public_key_bytes());

        // Receive and decode at least one encrypted video frame over the blind relay
        let mut decoder = MultiCodecDecoder::new();
        let mut got_frame = false;
        for _ in 0..10 {
            let pkt = tokio::time::timeout(Duration::from_secs(3), viewer_chan.recv_packet())
                .await
                .expect("frame timeout")
                .expect("pkt");
            let plain = v_cipher.decrypt(&pkt).expect("decrypt");
            if let Some((SessionMessage::VideoFrame { width, height, codec, is_keyframe, data, .. }, _)) =
                try_decode_frame::<SessionMessage>(&plain).expect("decode")
            {
                let decoded = decoder
                    .decode_frame(codec, is_keyframe, width, height, data)
                    .expect("decode video")
                    .expect("frame");
                assert_eq!(decoded.width, 128);
                assert_eq!(decoded.height, 72);
                got_frame = true;
                break;
            }
        }
        assert!(got_frame, "expected decoded video frame from host");

        // Send an input event and disconnect cleanly
        let input_raw = encode_frame(&SessionMessage::Input(InputEvent::MouseMove {
            x_norm: 0.5,
            y_norm: 0.5,
        }))
        .expect("encode input");
        let input_ct = v_cipher.encrypt(&input_raw).expect("encrypt input");
        viewer_chan.send_packet(input_ct).await.expect("send input");

        let disc_raw = encode_frame(&SessionMessage::Disconnect {
            reason: "test complete".into(),
        })
        .expect("encode disc");
        let disc_ct = v_cipher.encrypt(&disc_raw).expect("encrypt disc");
        viewer_chan.send_packet(disc_ct).await.expect("send disc");

        let _ = tokio::time::timeout(Duration::from_secs(2), host_task).await;
        host_pump.abort();
        viewer_pump.abort();
        server_handle.abort();
    }
}

//! ESP-IDF- and FreeRTOS-independent `no_std` async interfaces for openmac.
//!
//! Mirrors a modular wireless layout (`radio`, `sta`, `ap`, `mesh`, `awdl`) so
//! Embassy / `esp-hal` applications can drive openmac without depending on
//! ESP-IDF, FreeRTOS, or lwIP.

#![cfg_attr(not(any(test, feature = "std")), no_std)]

pub mod ap;
pub mod awdl;
pub mod error;
pub mod mesh;
pub mod radio;
pub mod sta;
pub mod types;
pub mod waker;

pub use error::{ConfigError, Error, RadioError, Result};
pub use types::{
    AuthMode, BoundedBytes, ChannelBandwidth, ChannelConfig, FrameBuf, KeyCipher, MacAddr, MeshId,
    OperatingMode, Passphrase, Ssid, BROADCAST_MAC, ZERO_MAC,
};

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    extern crate std;
    use std::sync::Arc;

    use crate::ap::{ApConfig, ApEvent, ApMachine, ApState};
    use crate::awdl::{
        AwdlChannelSequence, AwdlConfig, AwdlDataPathState, AwdlEvent, AwdlMachine, AwdlPeer,
        AwdlState,
    };
    use crate::error::{ConfigError, Error};
    use crate::mesh::{
        MeshConfig, MeshEvent, MeshMachine, MeshPath, MeshPeerState, MeshSecurityMode, MeshState,
    };
    use crate::radio::{
        KeySlotConfig, RadioCapabilities, RadioTransport, RxMeta, TxParams, TxStatus,
    };
    use crate::sta::{StaConfig, StaEvent, StaInput, StaMachine, StaState};
    use crate::types::{
        is_multicast_mac, is_valid_unicast_mac, AuthMode, ChannelConfig, FrameBuf, KeyCipher,
        MacAddr, MeshId, OperatingMode, Passphrase, Ssid,
    };
    use crate::waker::{poll_once, select2, Either, EventQueue, Signal};

    const MAC_A: MacAddr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const MAC_B: MacAddr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    const MAC_C: MacAddr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];

    struct TestWaker {
        wakes: AtomicUsize,
    }

    impl TestWaker {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                wakes: AtomicUsize::new(0),
            })
        }

        fn count(&self) -> usize {
            self.wakes.load(Ordering::SeqCst)
        }

        fn into_waker(self: &Arc<Self>) -> Waker {
            let ptr = Arc::into_raw(Arc::clone(self)) as *const ();
            // SAFETY: RawWaker vtable matches Arc<TestWaker> ownership rules.
            unsafe { Waker::from_raw(RawWaker::new(ptr, &VTABLE)) }
        }
    }

    unsafe fn clone_raw(ptr: *const ()) -> RawWaker {
        let arc = Arc::from_raw(ptr as *const TestWaker);
        let cloned = Arc::clone(&arc);
        core::mem::forget(arc);
        RawWaker::new(Arc::into_raw(cloned) as *const (), &VTABLE)
    }

    unsafe fn wake_raw(ptr: *const ()) {
        let arc = Arc::from_raw(ptr as *const TestWaker);
        arc.wakes.fetch_add(1, Ordering::SeqCst);
    }

    unsafe fn wake_by_ref_raw(ptr: *const ()) {
        let arc = Arc::from_raw(ptr as *const TestWaker);
        arc.wakes.fetch_add(1, Ordering::SeqCst);
        core::mem::forget(arc);
    }

    unsafe fn drop_raw(ptr: *const ()) {
        let _ = Arc::from_raw(ptr as *const TestWaker);
    }

    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(clone_raw, wake_raw, wake_by_ref_raw, drop_raw);

    fn block_on_once<F: Future + Unpin>(fut: &mut F) -> Option<F::Output> {
        let tw = TestWaker::new();
        let waker = tw.into_waker();
        let mut cx = Context::from_waker(&waker);
        match Pin::new(fut).poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    struct MockRadio {
        mac: MacAddr,
        mode: OperatingMode,
        channel: ChannelConfig,
        rx_frame: Option<FrameBuf<128>>,
        last_key: Option<KeySlotConfig>,
        now: u64,
    }

    impl MockRadio {
        fn new(mac: MacAddr) -> Self {
            Self {
                mac,
                mode: OperatingMode::Sta,
                channel: ChannelConfig::new_20(1),
                rx_frame: None,
                last_key: None,
                now: 1000,
            }
        }
    }

    impl RadioTransport for MockRadio {
        fn capabilities(&self) -> RadioCapabilities {
            RadioCapabilities {
                max_frame_len: 2352,
                supports_ht40: true,
                supports_hw_ccmp: true,
                hw_key_slots: 16,
                supports_apsta: true,
                supports_mesh: true,
                supports_awdl: true,
            }
        }

        fn mac_addr(&self) -> MacAddr {
            self.mac
        }

        async fn set_mode(&mut self, mode: OperatingMode) -> crate::Result<()> {
            self.mode = mode;
            Ok(())
        }

        async fn set_channel(&mut self, channel: ChannelConfig) -> crate::Result<()> {
            channel.validate()?;
            self.channel = channel;
            Ok(())
        }

        async fn transmit(
            &mut self,
            frame: &[u8],
            params: TxParams,
        ) -> crate::Result<TxStatus> {
            if frame.len() > 2352 {
                return Err(crate::RadioError::FrameTooLarge.into());
            }
            Ok(TxStatus {
                acked: params.wait_for_ack,
                retries: 0,
                rate: params.rate.unwrap_or(0x0b),
                token: params.token,
            })
        }

        async fn receive(&mut self, buf: &mut [u8]) -> crate::Result<(usize, RxMeta)> {
            let Some(ref frame) = self.rx_frame else {
                return Err(Error::Timeout);
            };
            if buf.len() < frame.len() {
                return Err(Error::BufferTooSmall);
            }
            let len = frame.len();
            buf[..len].copy_from_slice(frame.as_slice());
            Ok((
                len,
                RxMeta {
                    rssi: -52,
                    noise_floor: -92,
                    channel: self.channel.primary,
                    timestamp_us: self.now,
                    ..RxMeta::default()
                },
            ))
        }

        async fn set_key(&mut self, config: &KeySlotConfig) -> crate::Result<()> {
            self.last_key = Some(*config);
            Ok(())
        }

        async fn clear_key(&mut self, slot: u8) -> crate::Result<()> {
            if self.last_key.map(|k| k.slot) == Some(slot) {
                self.last_key = None;
            }
            Ok(())
        }

        fn now_us(&self) -> u64 {
            self.now
        }
    }

    #[test]
    fn mac_and_passphrase_helpers() {
        assert!(is_valid_unicast_mac(&MAC_A));
        assert!(!is_valid_unicast_mac(&[0; 6]));
        assert!(is_multicast_mac(&[0xFF; 6]));
        assert!(!is_valid_unicast_mac(&[0x01, 0, 0, 0, 0, 1]));

        let mut psk = Passphrase::from_bytes(b"hunter22").expect("valid psk");
        assert_eq!(psk.len(), 8);
        assert_eq!(format!("{psk:?}"), "<redacted len=8>");
        psk.zeroise();
        assert!(psk.is_empty());
    }

    #[test]
    fn radio_transport_async_smoke() {
        let mut radio = MockRadio::new(MAC_A);
        assert_eq!(radio.mac_addr(), MAC_A);
        assert!(radio.capabilities().supports_hw_ccmp);

        let tw = TestWaker::new();
        let w = tw.into_waker();
        let mut cx = Context::from_waker(&w);

        {
            let mut mode_fut = core::pin::pin!(radio.set_mode(OperatingMode::Mesh));
            assert_eq!(mode_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        }
        assert_eq!(radio.mode, OperatingMode::Mesh);

        {
            let mut ch_fut = core::pin::pin!(radio.set_channel(ChannelConfig::new_20(6)));
            assert_eq!(ch_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        }
        assert_eq!(radio.channel.primary, 6);

        let key = KeySlotConfig {
            slot: 2,
            mac: MAC_B,
            cipher: KeyCipher::Ccmp128,
            is_pairwise: true,
            key: [0x11; 16],
        };
        {
            let mut key_fut = core::pin::pin!(radio.set_key(&key));
            assert_eq!(key_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        }
        assert_eq!(radio.last_key, Some(key));

        let mut frame = FrameBuf::<128>::new();
        frame.copy_from_slice(&[0x80, 0x00, 0x00, 0x00]).expect("fits");
        radio.rx_frame = Some(frame);
        let mut rx_buf = [0u8; 64];
        {
            let mut rx_fut = core::pin::pin!(radio.receive(&mut rx_buf));
            match rx_fut.as_mut().poll(&mut cx) {
                Poll::Ready(Ok((len, meta))) => {
                    assert_eq!(len, 4);
                    assert_eq!(meta.channel, 6);
                    assert_eq!(meta.rssi, -52);
                }
                other => panic!("unexpected poll result: {other:?}"),
            }
        }

        let mut tx_fut = core::pin::pin!(radio.transmit(
            &[0x08; 16],
            TxParams {
                token: 42,
                ..TxParams::default()
            }
        ));
        assert_eq!(
            tx_fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok(TxStatus {
                acked: true,
                retries: 0,
                rate: 0x0b,
                token: 42,
            }))
        );
    }

    #[test]
    fn sta_state_machine_and_config() {
        let valid_cfg = StaConfig {
            ssid: Ssid::from_str_bytes("openmac-net").expect("ssid"),
            bssid: Some(MAC_B),
            auth_mode: AuthMode::Wpa2Psk,
            passphrase: Passphrase::from_bytes(b"correcthorse").expect("psk"),
            channel: Some(ChannelConfig::new_20(6)),
        };
        assert!(valid_cfg.validate().is_ok());

        let short_psk = StaConfig {
            passphrase: Passphrase::from_bytes(b"short").expect("psk"),
            ..valid_cfg.clone()
        };
        assert_eq!(
            short_psk.validate(),
            Err(Error::InvalidConfig(ConfigError::InvalidPassphrase))
        );

        let mut sm = StaMachine::new();
        assert_eq!(sm.state(), StaState::Idle);
        sm.set_target(MAC_B, 6);
        assert_eq!(sm.step(StaInput::StartScan), Ok(None));
        assert_eq!(sm.state(), StaState::Scanning);
        assert_eq!(
            sm.step(StaInput::StartConnect { encrypted: true }),
            Ok(None)
        );
        assert_eq!(sm.state(), StaState::Authenticating);
        assert_eq!(sm.step(StaInput::AuthOk), Ok(None));
        assert_eq!(sm.state(), StaState::Associating);
        assert_eq!(sm.step(StaInput::AssocOk), Ok(None));
        assert_eq!(sm.state(), StaState::Handshaking);
        assert_eq!(
            sm.step(StaInput::HandshakeOk),
            Ok(Some(StaEvent::Connected {
                bssid: MAC_B,
                channel: 6,
            }))
        );
        assert_eq!(sm.state(), StaState::Connected);
        assert_eq!(sm.step(StaInput::Disconnect), Ok(None));
        assert_eq!(sm.state(), StaState::Disconnecting);
        assert_eq!(
            sm.step(StaInput::LinkLost { reason: 3 }),
            Ok(Some(StaEvent::Disconnected { reason: 3 }))
        );
        assert_eq!(sm.state(), StaState::Idle);
        assert_eq!(sm.step(StaInput::AuthOk), Err(Error::InvalidState));
    }

    #[test]
    fn ap_state_machine_client_lifecycle() {
        let cfg = ApConfig {
            ssid: Ssid::from_str_bytes("openmac-ap").expect("ssid"),
            channel: ChannelConfig::new_20(11),
            beacon_interval_tu: 100,
            auth_mode: AuthMode::Open,
            passphrase: Passphrase::empty(),
            max_clients: 2,
            hidden: false,
        };

        let mut ap: ApMachine<4> = ApMachine::new();
        assert_eq!(ap.begin_start(&cfg), Ok(()));
        assert_eq!(ap.state(), ApState::Starting);
        assert_eq!(ap.finish_start(), Ok(ApEvent::Started { channel: 11 }));
        assert_eq!(ap.state(), ApState::Running);

        assert_eq!(
            ap.on_client_assoc(MAC_A, -45, false),
            Ok(ApEvent::ClientConnected { mac: MAC_A, aid: 1 })
        );
        assert_eq!(
            ap.on_client_authorized(MAC_A),
            Ok(ApEvent::ClientAuthorized { mac: MAC_A })
        );
        assert_eq!(
            ap.on_client_assoc(MAC_B, -60, true),
            Ok(ApEvent::ClientConnected { mac: MAC_B, aid: 2 })
        );
        assert_eq!(ap.on_client_assoc(MAC_C, -70, true), Err(Error::PeerTableFull));

        assert_eq!(
            ap.on_client_disassoc(MAC_A, 8),
            Ok(ApEvent::ClientDisconnected {
                mac: MAC_A,
                reason: 8,
            })
        );
        assert_eq!(ap.clients().len(), 1);
        assert_eq!(ap.begin_stop(), Ok(()));
        assert_eq!(ap.finish_stop(), Ok(ApEvent::Stopped));
        assert!(ap.clients().is_empty());
    }

    #[test]
    fn mesh_state_machine_peering_and_paths() {
        let cfg = MeshConfig {
            mesh_id: MeshId::from_str_bytes("jupiter-mesh").expect("mesh id"),
            channel: ChannelConfig::new_20(1),
            security: MeshSecurityMode::Sae,
            passphrase: Passphrase::from_bytes(b"mesh-secret-key").expect("psk"),
            max_peers: 4,
            forwarding_enabled: true,
            default_ttl: 31,
        };

        let mut mesh: MeshMachine<4, 8> = MeshMachine::new();
        assert_eq!(mesh.start(&cfg), Ok(MeshEvent::Started { channel: 1 }));
        assert_eq!(mesh.state(), MeshState::Active);

        assert_eq!(
            mesh.set_peer_state(MAC_B, MeshPeerState::OpenSent, 1, 0, -50, 100),
            Ok(None)
        );
        assert_eq!(
            mesh.set_peer_state(MAC_B, MeshPeerState::Established, 1, 9, -48, 200),
            Ok(Some(MeshEvent::PeerEstablished { mac: MAC_B }))
        );
        assert_eq!(mesh.peers().established_count(), 1);

        let path1 = MeshPath {
            dest: MAC_C,
            next_hop: MAC_B,
            seq_num: 10,
            metric: 500,
            hops: 2,
        };
        assert_eq!(
            mesh.update_path(path1),
            Ok(Some(MeshEvent::PathUpdated {
                dest: MAC_C,
                next_hop: MAC_B,
            }))
        );
        // Worse metric at same sequence number is ignored.
        let worse = MeshPath {
            metric: 700,
            ..path1
        };
        assert_eq!(mesh.update_path(worse), Ok(None));

        // Dropping peer invalidates dependent paths.
        assert_eq!(
            mesh.set_peer_state(MAC_B, MeshPeerState::Idle, 1, 9, -48, 300),
            Ok(Some(MeshEvent::PeerLost { mac: MAC_B }))
        );
        assert!(mesh.paths().lookup(&MAC_C).is_none());
        assert_eq!(mesh.stop(), Ok(MeshEvent::Stopped));
        assert_eq!(mesh.state(), MeshState::Stopped);
    }

    #[test]
    fn awdl_state_machine_election_and_slots() {
        let mut seq = AwdlChannelSequence::single_channel(6);
        seq.slots[1] = 44;
        let cfg = AwdlConfig {
            social_channel: 6,
            channel_seq: seq,
            sync_interval_tu: 16,
            metric: 100,
        };

        let mut awdl: AwdlMachine<4> = AwdlMachine::new(MAC_A);
        assert_eq!(
            awdl.start(&cfg),
            Ok(AwdlEvent::Started { social_channel: 6 })
        );
        assert_eq!(awdl.state(), AwdlState::Discovering);
        assert_eq!(awdl.current_channel(), 6);
        assert_eq!(awdl.advance_slot(), 44);

        let peer = AwdlPeer {
            mac: MAC_B,
            metric: 250,
            distance_to_master: 0,
            rssi: -40,
            last_seen_us: 1000,
            data_path: AwdlDataPathState::Idle,
        };
        assert_eq!(
            awdl.observe_peer(peer),
            Ok(Some(AwdlEvent::MasterChanged {
                top_master: MAC_B,
                metric: 100,
            }))
        );
        assert_eq!(awdl.state(), AwdlState::Synchronised);
        assert_eq!(awdl.election().top_master, MAC_B);
        assert_eq!(awdl.election().distance_to_master, 1);

        assert_eq!(
            awdl.set_peer_data_path(MAC_B, AwdlDataPathState::Active),
            Ok(AwdlEvent::DataPathChanged {
                mac: MAC_B,
                state: AwdlDataPathState::Active,
            })
        );
        assert_eq!(awdl.state(), AwdlState::DataPathActive);
        assert_eq!(awdl.stop(), Ok(AwdlEvent::Stopped));
        assert_eq!(awdl.state(), AwdlState::Stopped);
    }

    #[test]
    fn signal_and_event_queue_cancellation_safety() {
        let sig = Signal::new();
        let tw = TestWaker::new();
        let waker = tw.into_waker();
        let mut cx = Context::from_waker(&waker);

        // Poll once, drop future before signal fires -> must not retain stale waker.
        {
            let mut wait = sig.wait();
            assert_eq!(Pin::new(&mut wait).poll(&mut cx), Poll::Pending);
        }
        sig.set();
        assert_eq!(tw.count(), 0);
        assert!(sig.is_set());

        // Fresh waiter resolves immediately and consumes flag.
        let mut wait2 = sig.wait();
        assert_eq!(Pin::new(&mut wait2).poll(&mut cx), Poll::Ready(()));
        assert!(!sig.is_set());

        // EventQueue cancellation safety on send & recv.
        let q: EventQueue<u32, 2> = EventQueue::new();
        assert_eq!(q.try_send(10), Ok(()));
        assert_eq!(q.try_send(20), Ok(()));
        assert_eq!(q.try_send(30), Err(Error::QueueFull));

        // Dropping pending send must not drop or corrupt existing items.
        {
            let mut send_fut = q.send(30);
            assert_eq!(Pin::new(&mut send_fut).poll(&mut cx), Poll::Pending);
        }
        assert_eq!(q.try_recv(), Some(10));
        assert_eq!(tw.count(), 0);
        assert_eq!(q.try_recv(), Some(20));

        // Dropping pending recv leaves subsequent item intact.
        {
            let mut recv_fut = q.recv();
            assert_eq!(Pin::new(&mut recv_fut).poll(&mut cx), Poll::Pending);
        }
        assert_eq!(q.try_send(99), Ok(()));
        assert_eq!(tw.count(), 0);
        let mut recv2 = q.recv();
        assert_eq!(block_on_once(&mut recv2), Some(99));

        // poll_once helper returns Timeout when pending.
        let mut pending = q.recv();
        assert_eq!(poll_once(&mut pending, &mut cx), Err(Error::Timeout));
    }

    #[test]
    fn select2_races_futures_cleanly() {
        let sig = Signal::new();
        let q: EventQueue<u8, 1> = EventQueue::new();
        q.try_send(7).expect("fits");

        let tw = TestWaker::new();
        let waker = tw.into_waker();
        let mut cx = Context::from_waker(&waker);

        let mut raced = core::pin::pin!(select2(sig.wait(), q.recv()));
        assert_eq!(raced.as_mut().poll(&mut cx), Poll::Ready(Either::Second(7)));
    }
}

use super::*;

/// One `sendmmsg` must deliver every datagram, in order, to the peer the
/// caller named — the batch path is only correct if it is indistinguishable
/// from the one-syscall-per-packet loop.
#[test]
fn send_udp_batch_delivers_all_packets_in_order() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let packets: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i; 16 + i as usize]).collect();

        let sent = KcpSocket::send_udp_batch(&sender, &packets, peer);
        assert_eq!(sent, packets.len(), "sendmmsg reported a short send");

        let mut buf = [0u8; 64];
        for (i, pkt) in packets.iter().enumerate() {
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
                    .await
                    .expect("datagram did not arrive")
                    .unwrap();
            assert_eq!(from, sender.local_addr().unwrap());
            assert_eq!(&buf[..n], &pkt[..], "datagram {i} came back changed");
        }
    });
}

/// A single packet takes the ordinary path (`sendmmsg` needs at least two),
/// so the batch helper must decline rather than assume.
#[test]
fn send_udp_batch_declines_a_single_packet() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let packets = vec![b"one".to_vec()];
        assert_eq!(KcpSocket::send_udp_batch(&sender, &packets, peer), 0);
    });
}

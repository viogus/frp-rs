use super::*;

/// One `recvmmsg` must hand back every datagram that is queued, with the
/// sender address and length intact, and report `WouldBlock` when empty.
#[tokio::test]
async fn recv_datagrams_returns_queued_packets_in_order() {
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = receiver.local_addr().unwrap();
    for i in 0..3u8 {
        sender.send_to(&[i; 32], peer).await.unwrap();
    }

    let mut slots: Vec<Vec<u8>> = (0..RECV_BATCH)
        .map(|_| vec![0u8; DRIVER_RECV_BUF_SIZE])
        .collect();
    receiver.readable().await.unwrap();
    let batch = recv_datagrams(&receiver, &mut slots).unwrap();
    assert_eq!(batch.len(), 3, "one call must drain all three datagrams");
    for (idx, (slot, len, src)) in batch.iter().enumerate() {
        assert_eq!(*len, 32);
        assert_eq!(*src, sender.local_addr().unwrap());
        assert_eq!(
            slots[*slot][0], idx as u8,
            "datagrams must keep their order"
        );
    }

    // An empty socket reports the same `WouldBlock` the drain loop exits on.
    let err = recv_datagrams(&receiver, &mut slots).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
}

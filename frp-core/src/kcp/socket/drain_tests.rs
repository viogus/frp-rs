use super::*;

/// A full batch means more may be waiting, until the round bound.
#[test]
fn another_round_while_batches_stay_full() {
    assert!(another_drain_round(RECV_BATCH, RECV_BATCH, 1));
    assert!(another_drain_round(
        RECV_BATCH,
        RECV_BATCH,
        MAX_DRAIN_ROUNDS - 1
    ));
}

/// The bound is what keeps the driver's tick and write arms alive.
#[test]
fn no_round_past_the_bound() {
    assert!(!another_drain_round(
        RECV_BATCH,
        RECV_BATCH,
        MAX_DRAIN_ROUNDS
    ));
}

/// A short batch means the socket is drained; `WorthBlock` was handled by
/// the caller and an empty batch must not spin.
#[test]
fn no_round_after_a_short_or_empty_batch() {
    assert!(!another_drain_round(0, RECV_BATCH, 1));
    assert!(!another_drain_round(RECV_BATCH - 1, RECV_BATCH, 1));
}

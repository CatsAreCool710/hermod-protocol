//! A key store another app holds.

use hermod_e2ee::{Device, IN_USE_WAIT, KeyStoreInUse};
use std::time::{Duration, Instant};

/// A store another app holds is refused once the wait for it is over,
/// not later: the app is told soon that the account is open elsewhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_key_store_is_refused_when_the_wait_is_over() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let first = Device::open(Some(&path)).await.unwrap();
    let start = Instant::now();
    let err = Device::open(Some(&path)).await.unwrap_err();
    let took = start.elapsed();
    assert!(err.downcast_ref::<KeyStoreInUse>().is_some(), "{err:#}");
    assert!(took >= IN_USE_WAIT, "refused after {took:?}");
    assert!(
        took < IN_USE_WAIT + Duration::from_secs(1),
        "refused after {took:?}"
    );
    first.close().await.unwrap();
}

/// A store whose app lets go of it while another waits opens for that
/// other one, as when an app restarts.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_store_let_go_of_meanwhile_opens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let first = Device::open(Some(&path)).await.unwrap();
    let closing = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        first.close().await.unwrap();
    });
    let start = Instant::now();
    let second = Device::open(Some(&path)).await.unwrap();
    assert!(
        start.elapsed() < IN_USE_WAIT,
        "opened after {:?}",
        start.elapsed()
    );
    closing.await.unwrap();
    second.close().await.unwrap();
}

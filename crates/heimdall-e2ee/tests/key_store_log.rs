//! The key of an encrypted key store never goes into a log.
//!
//! In a file of its own, so in a process of its own: the test takes
//! every log line of the process.

use std::io::Write;
use std::sync::{Arc, Mutex};

use heimdall_e2ee::{Device, KeyStoreInUse};

/// Where every log line of the process goes.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The store's key is set by a statement, and sqlx logs statements: each
/// at debug level, and one that takes over a second as a warning, which
/// a log kept at its usual level has too. Opening a store that another
/// app holds waits two seconds. Neither line names the key.
#[tokio::test(flavor = "multi_thread")]
async fn the_key_of_a_key_store_is_not_logged() {
    let lines = Lines::default();
    let to = lines.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || to.clone())
        .init();
    // A line of this test's own, to know that lines are taken.
    tracing::warn!("the log is taken");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let key = [0xa7; 32];
    // A build without SQLCipher refuses the key, after it ran the
    // statement that sets it.
    if let Ok(first) = Device::open_with_key(Some(&path), Some(&key)).await {
        // The store is held: this waits, and fails.
        let err = Device::open_with_key(Some(&path), Some(&key))
            .await
            .unwrap_err();
        assert!(err.downcast_ref::<KeyStoreInUse>().is_some(), "{err:#}");
        drop(first);
    }

    let logged = String::from_utf8_lossy(&lines.0.lock().unwrap()).to_lowercase();
    assert!(logged.contains("the log is taken"), "{logged}");
    assert!(!logged.contains(&"a7".repeat(32)), "{logged}");
    assert!(!logged.contains("pragma key"), "{logged}");
}

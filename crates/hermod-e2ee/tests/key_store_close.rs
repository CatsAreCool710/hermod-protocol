//! A closed key store is let go of by the time `close` returns.

use hermod_e2ee::Device;

/// The files beside the store that are there only while it is open.
fn open_files(path: &std::path::Path) -> Vec<String> {
    let name = path.to_string_lossy().into_owned();
    ["-wal", "-shm", "-journal"]
        .iter()
        .map(|end| format!("{name}{end}"))
        .filter(|file| std::path::Path::new(file).exists())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_key_store_is_let_go_of_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    for _ in 0..20 {
        let mut keys = Device::open(Some(&path)).await.unwrap();
        // A write, so that the log holds something.
        keys.remember("seen", "yes").await.unwrap();
        keys.close().await.unwrap();
        // Its log is written back and gone, and nothing holds it: it
        // opens again straight away, without waiting for a lock.
        assert_eq!(open_files(&path), Vec::<String>::new());
        let started = std::time::Instant::now();
        let mut again = Device::open(Some(&path)).await.unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "opening again waited {:?}",
            started.elapsed()
        );
        assert_eq!(again.recall("seen").await.unwrap().as_deref(), Some("yes"));
        again.close().await.unwrap();
    }
}

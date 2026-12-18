//! Live S3 Object Lock smoke test.
//!
//! Runs only when `PLATFORM_WORM_BUCKET` and `TEST_WORM_SMOKE=1` are set and the
//! crate is built with `--features s3`. The smoke object is locked for the
//! bucket's retention period; run it against a staging bucket.

#![cfg(feature = "s3")]

use proof_registry::worm::WormStore;

#[test]
fn the_second_write_to_the_same_key_is_rejected() {
    if std::env::var("TEST_WORM_SMOKE").as_deref() != Ok("1") {
        eprintln!("skipping S3 WORM smoke: TEST_WORM_SMOKE is not 1");
        return;
    }
    let store = WormStore::from_env().expect("PLATFORM_WORM_BUCKET must build an S3 WORM store");
    assert!(store.is_s3(), "the smoke test must run against S3");
    let key = format!("_smoke/{}.json", uuid::Uuid::new_v4().simple());
    store.put(&key, b"{}").expect("first write must succeed");
    assert!(store.exists(&key));
    assert!(
        store.put(&key, b"changed").is_err(),
        "an existing WORM object must not be overwritten"
    );
    eprintln!("smoke object left in the bucket (locked): {key}");
}

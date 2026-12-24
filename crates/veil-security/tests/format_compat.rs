//! Files written by an earlier age release must stay readable after dependency updates.
use std::path::{Path, PathBuf};
use veil_security::{Keyring, Purpose};

// Synthetic data only. Written by VEIL's own code built against age 0.12.1; do not regenerate.
const PASSPHRASE: &str = "synthetic age 0.12 fixture";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/age-0.12.1").join(name)
}

#[test]
fn reads_keyring_and_objects_written_with_age_0_12_1() {
    let keys = Keyring::unlock(&fixture("keyring.age"), PASSPHRASE.into()).unwrap();
    // Longer than one 64 KiB stream chunk.
    let expected: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
    for (purpose, name) in [
        (Purpose::Profile, "profile.age"),
        (Purpose::Download, "download.age"),
        (Purpose::Backup, "backup.age"),
    ] {
        assert_eq!(&keys.read_small(purpose, &fixture(name)).unwrap()[..], &expected[..], "{name}");
    }
    assert!(keys.verify(Purpose::Profile, &fixture("download.age")).is_err());
    assert!(Keyring::unlock(&fixture("keyring.age"), "wrong".into()).is_err());
}

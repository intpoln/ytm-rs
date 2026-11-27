//! Secrets (the Google and Spotify sign-ins) in the OS credential store: Windows
//! Credential Manager, encrypted to the signed-in Windows user, on macOS the login
//! Keychain, or on Linux the Secret Service (GNOME Keyring, KWallet).
//!
//! A credential holds at most 2,560 bytes and a Google cookie is close to that, so a
//! secret is split over numbered entries: `name`, `name #2`, `name #3`, …
//! Older Unix versions sometimes saved a plaintext file. Migrate it when the store
//! is available. A failed save never creates another plaintext copy.

use std::path::{Path, PathBuf};

use anyhow::Context;

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
const SERVICE: &str = "ytm-rs";

/// The credential names for `name`, scoped to the data folder when it isn't the
/// default one (`YTM_DATA_DIR` dev profiles, tests), so those never share or touch
/// the real sign-ins.
fn key(name: &str, data_dir: &Path) -> String {
    let default = directories::ProjectDirs::from("", "", "ytm-rs").map(|d| d.data_dir().to_path_buf());
    if default.as_deref() == Some(data_dir) {
        name.to_owned()
    } else {
        format!("{name} ({})", data_dir.display())
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod store {
    /// Credential Manager's limit on one secret. Secrets written in parts are read back
    /// by this size everywhere, so those saved in parts by earlier versions still load.
    const CHUNK: usize = 2560;
    /// How much of a secret one entry holds when written. The Keychain and the Secret
    /// Service have no such limit, and on macOS every entry asks for access on its own
    /// (after each update, since the app is signed ad hoc), so there the whole secret
    /// goes in one entry: one prompt instead of one per part.
    #[cfg(windows)]
    const WRITE_CHUNK: usize = CHUNK;
    #[cfg(not(windows))]
    const WRITE_CHUNK: usize = usize::MAX;
    #[cfg(not(test))]
    fn entry(key: &str, part: usize) -> keyring::Result<keyring::Entry> {
        keyring::Entry::new(super::SERVICE, &part_name(key, part))
    }

    fn part_name(key: &str, part: usize) -> String {
        if part == 0 { key.to_owned() } else { format!("{key} #{}", part + 1) }
    }

    #[cfg(test)]
    pub(super) fn entry(key: &str, part: usize) -> keyring::Result<std::sync::Arc<keyring::Entry>> {
        use std::collections::HashMap;
        use std::sync::{Arc, LazyLock, Mutex};
        let user = part_name(key, part);
        if std::env::var_os("YTM_TEST_KEYRING").is_some() {
            return keyring::Entry::new(super::SERVICE, &user).map(Arc::new);
        }
        // A mock keeps its secret in the entry, so reuse one entry for each name.
        static ENTRIES: LazyLock<Mutex<HashMap<String, Arc<keyring::Entry>>>> = LazyLock::new(Mutex::default);
        Ok(ENTRIES.lock().unwrap().entry(user).or_insert_with(|| {
            Arc::new(keyring::Entry::new_with_credential(Box::<keyring::mock::MockCredential>::default()))
        }).clone())
    }

    pub fn get(key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let mut out = Vec::new();
        for part in 0.. {
            match entry(key, part)?.get_secret() {
                Ok(bytes) => {
                    let full = bytes.len() == CHUNK;
                    out.extend(bytes);
                    if !full {
                        break;
                    }
                }
                Err(keyring::Error::NoEntry) if part == 0 => return Ok(None),
                Err(keyring::Error::NoEntry) => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Some(out))
    }

    pub fn set(key: &str, secret: &[u8]) -> anyhow::Result<()> {
        // A secret of an exact multiple of CHUNK ends with an empty part, so reading knows
        // where it stops. Written whole (WRITE_CHUNK), one of exactly CHUNK bytes makes the
        // reader look for a second part, which isn't there: `delete_from` below removes
        // any an earlier version left.
        let mut parts: Vec<&[u8]> = secret.chunks(WRITE_CHUNK).collect();
        if (WRITE_CHUNK == CHUNK && secret.len().is_multiple_of(CHUNK)) || secret.is_empty() {
            parts.push(&[]);
        }
        for (i, part) in parts.iter().enumerate() {
            entry(key, i)?.set_secret(part)?;
        }
        delete_from(key, parts.len())
    }

    pub fn delete(key: &str) -> anyhow::Result<()> {
        delete_from(key, 0)
    }

    /// Delete parts `first..` (left over from a longer secret).
    fn delete_from(key: &str, first: usize) -> anyhow::Result<()> {
        for part in first.. {
            match entry(key, part)?.delete_credential() {
                Ok(()) => {}
                Err(keyring::Error::NoEntry) => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

fn data_file(dir: &Path, key: &str, extension: &str) -> PathBuf {
    let safe: String = key.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    dir.join(format!("{safe}.{extension}"))
}

fn remove_file(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(not(windows))]
mod legacy {
    use std::path::Path;

    pub fn read(key: &str, dir: &Path) -> anyhow::Result<Option<Vec<u8>>> {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let mut file = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(super::data_file(dir, key, "secret")) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let meta = file.metadata()?;
        // geteuid() takes no arguments and cannot fail.
        anyhow::ensure!(meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
            "refusing to import a credential from an unsafe legacy file");
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    pub fn delete(key: &str, dir: &Path) -> anyhow::Result<()> {
        Ok(super::remove_file(&super::data_file(dir, key, "secret"))?)
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod store {
    pub fn get(_key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    pub fn set(_key: &str, _secret: &[u8]) -> anyhow::Result<()> {
        anyhow::bail!("no system credential store is available on this platform")
    }
    pub fn delete(_key: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

// Serialize the complete operation, including migration, so an old file can't replace
// a concurrent sign-in or restore a session that was just removed.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn forget(key: &str, _dir: &Path) -> anyhow::Result<()> {
    let from_store = store::delete(key);
    #[cfg(not(windows))]
    legacy::delete(key, _dir).context("could not remove the old plaintext credential file")?;
    from_store
}

fn load(key: &str, dir: &Path, signed_out: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    // A locked store may have refused the last sign-out. Retry deletion before ever
    // considering that credential for sign-in, including after restarting the app.
    match signed_out.symlink_metadata() {
        Ok(_) => {
            forget(key, dir)?;
            remove_file(signed_out)?;
            return Ok(None);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let stored = store::get(key)?;
    #[cfg(not(windows))]
    {
        let secret = match stored {
            Some(secret) => secret,
            None => {
                let Some(secret) = legacy::read(key, dir)? else { return Ok(None) };
                store::set(key, &secret).context("could not migrate the legacy credential into the system store")?;
                secret
            }
        };
        if let Err(e) = legacy::delete(key, dir) {
            log::warn!("couldn't remove the old plaintext credential file: {e:#}");
        }
        Ok(Some(secret))
    }
    #[cfg(windows)]
    Ok(stored)
}

/// The secret saved under `name`, if any.
pub fn get(name: &str, data_dir: &Path) -> Option<Vec<u8>> {
    let _one = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    load(&key(name, data_dir), data_dir, &data_file(data_dir, name, "signed-out")).unwrap_or_else(|e| {
        log::warn!("couldn't read {name} from the credential store: {e:#}");
        None
    })
}

pub fn set(name: &str, data_dir: &Path, secret: &[u8]) -> anyhow::Result<()> {
    let _one = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let key = key(name, data_dir);
    store::set(&key, secret).context("could not save the secret; unlock or enable the system credential store")?;
    #[cfg(not(windows))]
    legacy::delete(&key, data_dir).context("saved the secret but could not remove the old plaintext credential file")?;
    remove_file(&data_file(data_dir, name, "signed-out")).context("could not clear the previous sign-out")?;
    Ok(())
}

pub fn delete(name: &str, data_dir: &Path) {
    let _one = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let key = key(name, data_dir);
    let marker = data_file(data_dir, name, "signed-out");
    if let Err(e) = forget(&key, data_dir) {
        log::warn!("couldn't delete {name}: {e:#}; deletion will be retried when the store is available");
        if let Err(e) = std::fs::File::create_new(&marker)
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            log::warn!("couldn't record the pending sign-out: {e}");
        }
    } else if let Err(e) = remove_file(&marker) {
        log::warn!("couldn't clear the previous sign-out: {e}");
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn round_trip_across_chunks() {
        let key = &format!("ytm-rs vault test {}", std::process::id());
        for len in [0, 10, 2560, 2561, 6000, 100] {
            let secret: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            super::store::set(key, &secret).unwrap();
            assert_eq!(super::store::get(key).unwrap().unwrap(), secret, "{len} bytes");
        }
        super::store::delete(key).unwrap();
        assert!(super::store::get(key).unwrap().is_none());
    }
}

#[cfg(all(test, windows))]
mod stress {
    #[test]
    #[ignore]
    fn parallel_stress() {
        let pid = std::process::id();
        let handles: Vec<_> = (0..4)
            .map(|t| {
                std::thread::spawn(move || {
                    for round in 0..15 {
                        let key = format!("ytm-rs stress {pid} {t}");
                        super::store::set(&key, &vec![7u8; 6000]).unwrap();
                        super::store::set(&key, &[7u8; 100]).unwrap();
                        assert_eq!(super::store::get(&key).unwrap().unwrap().len(), 100, "round {round}");
                        super::store::delete(&key).unwrap();
                        for part in 0..3 {
                            assert!(matches!(super::store::entry(&key, part).unwrap().get_secret(), Err(keyring::Error::NoEntry)), "thread {t} round {round} part {part} left");
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod unix_tests {
    use crate::scrobble_tests::Profile;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, symlink};

    fn write_legacy(path: &std::path::Path) {
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap().write_all(b"legacy").unwrap();
    }

    #[test]
    fn migrates_legacy_file_and_saves_only_in_keyring() {
        let dir = Profile::new();
        let key = super::key("test", &dir.0);
        let legacy = super::data_file(&dir.0, &key, "secret");
        write_legacy(&legacy);
        assert_eq!(super::get("test", &dir.0).unwrap(), b"legacy");
        assert!(!legacy.exists());
        for len in [0, 10, 2560, 2561, 6000, 100] {
            let secret: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            super::set("test", &dir.0, &secret).unwrap();
            assert_eq!(super::get("test", &dir.0).unwrap(), secret, "{len} bytes");
        }
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
        super::delete("test", &dir.0);
        assert!(super::get("test", &dir.0).is_none());
    }

    #[test]
    fn legacy_symlink_is_never_imported() {
        let dir = Profile::new();
        let key = super::key("test", &dir.0);
        let other = dir.0.join("other");
        write_legacy(&other);
        symlink(&other, super::data_file(&dir.0, &key, "secret")).unwrap();
        assert!(super::get("test", &dir.0).is_none());
        assert!(super::store::get(&key).unwrap().is_none());
        super::delete("test", &dir.0);
        assert_eq!(std::fs::read(other).unwrap(), b"legacy");
    }

    #[test]
    fn locked_keyring_creates_no_file_and_preserves_old_copy_on_failure() {
        if std::env::var_os("YTM_TEST_KEYRING").is_some() {
            return; // Error injection needs the in-memory test store.
        }
        let dir = Profile::new();
        let key = super::key("test", &dir.0);
        let entry = super::store::entry(&key, 0).unwrap();
        let mock = entry.get_credential().downcast_ref::<keyring::mock::MockCredential>().unwrap();
        let refuse = || mock.set_error(keyring::Error::Invalid("store".into(), "locked".into()));
        refuse();
        assert!(super::set("test", &dir.0, b"new").is_err());
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
        let legacy = super::data_file(&dir.0, &key, "secret");
        write_legacy(&legacy);
        refuse();
        assert!(super::get("test", &dir.0).is_none());
        assert_eq!(std::fs::read(&legacy).unwrap(), b"legacy");
        // Refusing cleanup of a multipart entry also prevents migration from discarding the original.
        let tail = super::store::entry(&key, 1).unwrap();
        tail.get_credential().downcast_ref::<keyring::mock::MockCredential>().unwrap()
            .set_error(keyring::Error::Invalid("store".into(), "locked".into()));
        assert!(super::get("test", &dir.0).is_none());
        assert_eq!(std::fs::read(&legacy).unwrap(), b"legacy");
        refuse();
        super::delete("test", &dir.0);
        assert!(!legacy.exists());
        assert!(super::data_file(&dir.0, "test", "signed-out").is_file());
        assert!(super::get("test", &dir.0).is_none());
        assert!(super::store::get(&key).unwrap().is_none());
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
    }

    /// Older versions split large secrets across multiple credential entries.
    #[test]
    fn parts_from_earlier_versions() {
        let key = &format!("ytm-rs vault parts test {}", std::process::id());
        let old: Vec<u8> = (0..2660).map(|i| (i % 251) as u8).collect();
        let (first, second) = old.split_at(2560);
        let part = |i| super::store::entry(key, i).unwrap();
        if part(0).set_secret(first).is_err() {
            eprintln!("no credential store here, skipped");
            return;
        }
        part(1).set_secret(second).unwrap();
        assert_eq!(super::store::get(key).unwrap().unwrap(), old);
        let new = vec![7u8; 3000];
        super::store::set(key, &new).unwrap();
        assert_eq!(super::store::get(key).unwrap().unwrap(), new);
        assert!(matches!(part(1).get_secret(), Err(keyring::Error::NoEntry)), "old second part left");
        super::store::delete(key).unwrap();
        assert!(super::store::get(key).unwrap().is_none());
    }
}

//! Backup and restoration engine. Archives are gzip-compressed tar streams
//! encrypted with AES-256-GCM; the key is PBKDF2-HMAC-SHA256 of a passphrase.

use std::fs::{self, File};
use std::io::{BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;

const MAGIC_V1: &[u8; 7] = b"XYZBAK1";
const MAGIC_V2: &[u8; 7] = b"XYZBAK2";
const MAGIC_V3: &[u8; 7] = b"XYZBAK3";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
// V1 archives shipped with 100k rounds; V2/V3 use 600k.
const ROUNDS_V1: u32 = 100_000;
const ROUNDS_V2: u32 = 600_000;
// V3 encrypts the gzip stream in independent records so a full rootfs backup
// never has to be held in memory.
const CHUNK_SIZE: usize = 1024 * 1024;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupError {
    BadArchive,
    WrongPassphrase,
    IoFailed,
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for BackupError {}

fn random_bytes(count: usize) -> Result<Vec<u8>, BackupError> {
    let mut file = File::open("/dev/urandom").map_err(|_| BackupError::IoFailed)?;
    let mut bytes = vec![0u8; count];
    file.read_exact(&mut bytes)
        .map_err(|_| BackupError::IoFailed)?;
    Ok(bytes)
}

fn derive_key(passphrase: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase, salt, rounds, &mut key);
    key
}

/// Stage next to the destination: app-private data is writable, while
/// `std::env::temp_dir()` is not guaranteed to be on Android.
fn temp_path(base: &Path, label: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    base.join(format!(
        ".piuterm-backup-{}-{seq}-{label}",
        std::process::id()
    ))
}

/// Per-record nonce: unique for each chunk under the same random base nonce.
fn chunk_nonce(base: &[u8], index: u32) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&base[..NONCE_LEN]);
    for (offset, byte) in index.to_le_bytes().iter().enumerate() {
        nonce[NONCE_LEN - 4 + offset] ^= byte;
    }
    nonce
}

fn compress_to_file(source: &Path, destination: &Path) -> Result<(), BackupError> {
    let mut encoder = flate2::write::GzEncoder::new(
        File::create(destination).map_err(|_| BackupError::IoFailed)?,
        flate2::Compression::default(),
    );
    {
        let mut builder = tar::Builder::new(&mut encoder);
        builder.follow_symlinks(false);
        builder
            .append_dir_all("", source)
            .map_err(|_| BackupError::IoFailed)?;
        builder.finish().map_err(|_| BackupError::IoFailed)?;
    }
    encoder.finish().map_err(|_| BackupError::IoFailed)?;
    Ok(())
}

/// Creates an encrypted backup of `source` at `destination`.
///
/// V3 streams the gzip-tar through bounded AES-GCM records; the plaintext is
/// staged in a temp file, so memory use does not grow with the rootfs size.
pub fn create_backup(
    source: &Path,
    destination: &Path,
    passphrase: &[u8],
) -> Result<(), BackupError> {
    let salt = random_bytes(SALT_LEN)?;
    let base = random_bytes(NONCE_LEN)?;
    let plain = temp_path(destination.parent().unwrap_or(Path::new(".")), "plain");
    compress_to_file(source, &plain)?;
    let result = (|| {
        let mut input = File::open(&plain).map_err(|_| BackupError::IoFailed)?;
        let mut output =
            BufWriter::new(File::create(destination).map_err(|_| BackupError::IoFailed)?);
        output
            .write_all(MAGIC_V3)
            .map_err(|_| BackupError::IoFailed)?;
        output.write_all(&salt).map_err(|_| BackupError::IoFailed)?;
        output.write_all(&base).map_err(|_| BackupError::IoFailed)?;
        let cipher = Aes256Gcm::new_from_slice(&derive_key(passphrase, &salt, ROUNDS_V2))
            .map_err(|_| BackupError::BadArchive)?;
        let mut buffer = vec![0u8; CHUNK_SIZE];
        let mut index = 0u32;
        loop {
            let read = input.read(&mut buffer).map_err(|_| BackupError::IoFailed)?;
            if read == 0 {
                break;
            }
            let nonce = chunk_nonce(&base, index);
            let ciphertext = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &buffer[..read],
                        aad: MAGIC_V3,
                    },
                )
                .map_err(|_| BackupError::BadArchive)?;
            output
                .write_all(&(ciphertext.len() as u32).to_le_bytes())
                .map_err(|_| BackupError::IoFailed)?;
            output
                .write_all(&nonce)
                .map_err(|_| BackupError::IoFailed)?;
            output
                .write_all(&ciphertext)
                .map_err(|_| BackupError::IoFailed)?;
            index = index.checked_add(1).ok_or(BackupError::BadArchive)?;
        }
        output
            .write_all(&0u32.to_le_bytes())
            .map_err(|_| BackupError::IoFailed)?;
        output.flush().map_err(|_| BackupError::IoFailed)
    })();
    let _ = fs::remove_file(&plain);
    result
}

/// Restores an encrypted backup into `destination`.
pub fn restore_backup(
    archive: &Path,
    destination: &Path,
    passphrase: &[u8],
) -> Result<(), BackupError> {
    let mut file = File::open(archive).map_err(|_| BackupError::IoFailed)?;
    let mut magic = [0u8; 7];
    file.read_exact(&mut magic)
        .map_err(|_| BackupError::BadArchive)?;
    if &magic == MAGIC_V3 {
        return restore_v3(file, destination, passphrase);
    }
    let mut input = magic.to_vec();
    file.read_to_end(&mut input)
        .map_err(|_| BackupError::IoFailed)?;
    let (magic, rounds) = if input.starts_with(MAGIC_V2) {
        (MAGIC_V2.as_slice(), ROUNDS_V2)
    } else if input.starts_with(MAGIC_V1) {
        (MAGIC_V1.as_slice(), ROUNDS_V1)
    } else {
        return Err(BackupError::BadArchive);
    };
    let header = magic.len() + SALT_LEN + NONCE_LEN;
    if input.len() < header {
        return Err(BackupError::BadArchive);
    }
    let salt = &input[magic.len()..magic.len() + SALT_LEN];
    let nonce = &input[magic.len() + SALT_LEN..header];
    let cipher = Aes256Gcm::new_from_slice(&derive_key(passphrase, salt, rounds))
        .map_err(|_| BackupError::BadArchive)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &input[header..],
                aad: magic,
            },
        )
        .map_err(|_| BackupError::WrongPassphrase)?;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(Cursor::new(plaintext)));
    archive
        .unpack(destination)
        .map_err(|_| BackupError::IoFailed)
}

fn restore_v3(mut file: File, destination: &Path, passphrase: &[u8]) -> Result<(), BackupError> {
    let mut salt = [0u8; SALT_LEN];
    let mut base = [0u8; NONCE_LEN];
    file.read_exact(&mut salt)
        .map_err(|_| BackupError::BadArchive)?;
    file.read_exact(&mut base)
        .map_err(|_| BackupError::BadArchive)?;
    let cipher = Aes256Gcm::new_from_slice(&derive_key(passphrase, &salt, ROUNDS_V2))
        .map_err(|_| BackupError::BadArchive)?;
    let plain = temp_path(destination.parent().unwrap_or(Path::new(".")), "restore");
    let result = (|| {
        let mut output = BufWriter::new(File::create(&plain).map_err(|_| BackupError::IoFailed)?);
        let mut index = 0u32;
        'records: loop {
            let mut length = [0u8; 4];
            let mut filled = 0;
            while filled < 4 {
                match file.read(&mut length[filled..]) {
                    Ok(0) if filled == 0 => break 'records,
                    Ok(0) => return Err(BackupError::BadArchive),
                    Ok(read) => filled += read,
                    Err(_) => return Err(BackupError::BadArchive),
                }
            }
            let length = u32::from_le_bytes(length) as usize;
            if length == 0 {
                break;
            }
            if length > CHUNK_SIZE + 64 {
                return Err(BackupError::BadArchive);
            }
            let mut nonce = [0u8; NONCE_LEN];
            file.read_exact(&mut nonce)
                .map_err(|_| BackupError::BadArchive)?;
            if nonce != chunk_nonce(&base, index) {
                return Err(BackupError::BadArchive);
            }
            let mut ciphertext = vec![0u8; length];
            file.read_exact(&mut ciphertext)
                .map_err(|_| BackupError::BadArchive)?;
            let plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: MAGIC_V3,
                    },
                )
                .map_err(|_| BackupError::WrongPassphrase)?;
            output
                .write_all(&plaintext)
                .map_err(|_| BackupError::IoFailed)?;
            index = index.checked_add(1).ok_or(BackupError::BadArchive)?;
        }
        output.flush().map_err(|_| BackupError::IoFailed)?;
        drop(output);
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(
            File::open(&plain).map_err(|_| BackupError::IoFailed)?,
        ));
        archive
            .unpack(destination)
            .map_err(|_| BackupError::IoFailed)
    })();
    let _ = fs::remove_file(&plain);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn compress_to_vec(source: &Path) -> Result<Vec<u8>, BackupError> {
        let path = temp_path(Path::new("/tmp"), "test-compress");
        compress_to_file(source, &path)?;
        let bytes = fs::read(&path).map_err(|_| BackupError::IoFailed);
        let _ = fs::remove_file(&path);
        bytes
    }

    fn fixture(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("piuterm-backup-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("home")).expect("fixture dir");
        fs::write(dir.join("home/note.txt"), b"hello piuterm").expect("fixture file");
        symlink("note.txt", dir.join("home/link")).expect("fixture symlink");
        dir
    }

    #[test]
    fn backup_and_restore_roundtrip() {
        let dir = fixture("roundtrip");
        let archive = dir.with_extension("bak");
        create_backup(&dir.join("home"), &archive, b"secret").expect("backup");
        let restored = dir.join("restored");
        restore_backup(&archive, &restored, b"secret").expect("restore");
        assert_eq!(
            fs::read(restored.join("note.txt")).expect("restored file"),
            b"hello piuterm"
        );
        assert_eq!(
            fs::read_link(restored.join("link")).expect("restored symlink"),
            Path::new("note.txt")
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&archive);
    }

    #[test]
    fn wrong_passphrase_is_rejected() {
        let dir = fixture("wrongpass");
        let archive = dir.with_extension("bak");
        create_backup(&dir.join("home"), &archive, b"right").expect("backup");
        assert_eq!(
            restore_backup(&archive, &dir.join("out"), b"wrong"),
            Err(BackupError::WrongPassphrase)
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&archive);
    }

    #[test]
    fn legacy_v1_archive_is_restorable() {
        let dir = fixture("legacyv1");
        let archive = dir.with_extension("v1.bak");
        let salt = [7u8; SALT_LEN];
        let nonce = [11u8; NONCE_LEN];
        let cipher =
            Aes256Gcm::new_from_slice(&derive_key(b"secret", &salt, ROUNDS_V1)).expect("v1 cipher");
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &compress_to_vec(&dir.join("home")).expect("compress"),
                    aad: MAGIC_V1,
                },
            )
            .expect("v1 encrypt");
        let mut bytes = MAGIC_V1.to_vec();
        bytes.extend_from_slice(&salt);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&ciphertext);
        fs::write(&archive, bytes).expect("write v1 archive");
        let restored = dir.join("restored");
        restore_backup(&archive, &restored, b"secret").expect("restore v1");
        assert_eq!(
            fs::read(restored.join("note.txt")).expect("restored file"),
            b"hello piuterm"
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&archive);
    }

    #[test]
    fn v3_spans_multiple_chunks() {
        let dir = fixture("chunked");
        let payload: Vec<u8> = (0..CHUNK_SIZE + 4096).map(|i| (i % 251) as u8).collect();
        fs::write(dir.join("home/big.bin"), &payload).expect("large fixture");
        let archive = dir.with_extension("v3.bak");
        create_backup(&dir.join("home"), &archive, b"secret").expect("backup");
        let header = fs::metadata(&archive).expect("archive size").len() as usize;
        assert!(header > MAGIC_V3.len() + SALT_LEN + NONCE_LEN + 12);
        let restored = dir.join("restored");
        restore_backup(&archive, &restored, b"secret").expect("restore");
        assert_eq!(
            fs::read(restored.join("big.bin")).expect("restored file"),
            payload
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&archive);
    }

    #[test]
    fn corrupted_archive_is_rejected() {
        let dir = fixture("corrupt");
        let bad = dir.join("bad.bak");
        fs::write(&bad, b"NOTPIUTERM").expect("bad archive");
        assert_eq!(
            restore_backup(&bad, &dir.join("out"), b"pw"),
            Err(BackupError::BadArchive)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

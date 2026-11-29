//! Rootfs installer for the archm packages produced by DownloadRootfsTask.
//! The build still downloads and SHA-256-verifies the tarball; this crate only
//! handles the packaged zip + TSV manifest on the device.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub kind: char,
    pub path: String,
    pub mode: u32,
    pub target: Option<String>,
    pub size: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Manifest {
    pub entries: Vec<ManifestEntry>,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootfsError {
    BadManifest,
    UnsafePath,
    BadArchive,
    UnsupportedCompression,
    IoFailed,
}

impl std::fmt::Display for RootfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RootfsError {}

/// Rejects absolute paths, parent traversal and embedded NULs, matching the
/// installer's safety rule without following symlinks.
pub fn is_safe_entry_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    let candidate = Path::new(path);
    if candidate.is_absolute() {
        return false;
    }
    candidate
        .components()
        .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

/// Parses the build-time TSV: first line is `B\t<total bytes>`.
pub fn parse_manifest(text: &str) -> Result<Manifest, RootfsError> {
    let mut lines = text.lines();
    let header = lines.next().ok_or(RootfsError::BadManifest)?;
    let total_bytes = header
        .strip_prefix("B\t")
        .and_then(|value| value.trim().parse().ok())
        .ok_or(RootfsError::BadManifest)?;
    let mut manifest = Manifest {
        total_bytes,
        entries: Vec::new(),
    };
    for line in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        let kind = fields
            .first()
            .and_then(|f| f.chars().next())
            .ok_or(RootfsError::BadManifest)?;
        let path = fields.get(1).copied().ok_or(RootfsError::BadManifest)?;
        if !is_safe_entry_path(path) {
            return Err(RootfsError::UnsafePath);
        }
        let mode = fields
            .get(2)
            .and_then(|value| value.parse().ok())
            .ok_or(RootfsError::BadManifest)?;
        let (target, size) = match kind {
            'D' => (None, 0),
            'L' => (
                Some(fields.get(3).ok_or(RootfsError::BadManifest)?.to_string()),
                0,
            ),
            'F' => (
                None,
                fields
                    .get(3)
                    .and_then(|value| value.parse().ok())
                    .ok_or(RootfsError::BadManifest)?,
            ),
            _ => return Err(RootfsError::BadManifest),
        };
        manifest.entries.push(ManifestEntry {
            kind,
            path: path.to_string(),
            mode,
            target,
            size,
        });
    }
    Ok(manifest)
}

fn u16le(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?))
}

fn u32le(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
}

#[derive(Clone, Copy)]
struct ZipEntryInfo {
    local_offset: u64,
    method: u16,
    compressed_size: u64,
}

/// Indexes the central directory without loading the archive into memory.
/// The rootfs zip is hundreds of megabytes, so only the tail and directory
/// headers are buffered here.
fn zip_index(file: &mut File) -> Result<HashMap<String, ZipEntryInfo>, RootfsError> {
    let len = file
        .seek(SeekFrom::End(0))
        .map_err(|_| RootfsError::IoFailed)?;
    let tail_len = len.min(65_557) as usize;
    file.seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|_| RootfsError::IoFailed)?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|_| RootfsError::IoFailed)?;
    let eocd = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| tail[i..].starts_with(&[0x50, 0x4b, 0x05, 0x06]))
        .ok_or(RootfsError::BadArchive)?;
    let count = u16le(&tail[eocd + 10..]).ok_or(RootfsError::BadArchive)? as usize;
    let mut offset = u32le(&tail[eocd + 16..]).ok_or(RootfsError::BadArchive)? as usize;
    let mut entries = HashMap::with_capacity(count);
    for _ in 0..count {
        let mut header = [0u8; 46];
        file.seek(SeekFrom::Start(offset as u64))
            .map_err(|_| RootfsError::BadArchive)?;
        file.read_exact(&mut header)
            .map_err(|_| RootfsError::BadArchive)?;
        if !header.starts_with(&[0x50, 0x4b, 0x01, 0x02]) {
            return Err(RootfsError::BadArchive);
        }
        let method = u16le(&header[10..]).ok_or(RootfsError::BadArchive)?;
        let compressed_size = u32le(&header[20..]).ok_or(RootfsError::BadArchive)? as u64;
        let name_len = u16le(&header[28..]).ok_or(RootfsError::BadArchive)? as usize;
        let extra_len = u16le(&header[30..]).ok_or(RootfsError::BadArchive)? as usize;
        let comment_len = u16le(&header[32..]).ok_or(RootfsError::BadArchive)? as usize;
        let local_offset = u32le(&header[42..]).ok_or(RootfsError::BadArchive)? as usize;
        let mut name = vec![0u8; name_len];
        file.read_exact(&mut name)
            .map_err(|_| RootfsError::BadArchive)?;
        entries.insert(
            String::from_utf8(name).map_err(|_| RootfsError::BadArchive)?,
            ZipEntryInfo {
                local_offset: local_offset as u64,
                method,
                compressed_size,
            },
        );
        offset = offset
            .checked_add(46)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
            .ok_or(RootfsError::BadArchive)?;
    }
    Ok(entries)
}

/// Streams one entry straight into `out`, so neither the archive nor a single
/// guest file is ever held in memory in full.
fn extract_zip_entry(
    file: &mut File,
    info: ZipEntryInfo,
    out: &mut impl Write,
) -> Result<(), RootfsError> {
    let mut local = [0u8; 30];
    file.seek(SeekFrom::Start(info.local_offset))
        .map_err(|_| RootfsError::BadArchive)?;
    file.read_exact(&mut local)
        .map_err(|_| RootfsError::BadArchive)?;
    if !local.starts_with(&[0x50, 0x4b, 0x03, 0x04]) {
        return Err(RootfsError::BadArchive);
    }
    let name_len = u16le(&local[26..]).ok_or(RootfsError::BadArchive)? as u64;
    let extra_len = u16le(&local[28..]).ok_or(RootfsError::BadArchive)? as u64;
    let start = info
        .local_offset
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or(RootfsError::BadArchive)?;
    file.seek(SeekFrom::Start(start))
        .map_err(|_| RootfsError::BadArchive)?;
    let limited = (&mut *file).take(info.compressed_size);
    match info.method {
        0 => {
            let mut source = limited;
            std::io::copy(&mut source, out).map_err(|_| RootfsError::BadArchive)?;
        }
        8 => {
            let mut decoder = flate2::read::DeflateDecoder::new(limited);
            std::io::copy(&mut decoder, out).map_err(|_| RootfsError::BadArchive)?;
        }
        _ => return Err(RootfsError::UnsupportedCompression),
    }
    Ok(())
}

/// Extracts the packaged tree under `root`, creating directories, symlinks and
/// file modes from the manifest. Existing complete installs are left alone.
pub fn install(zip_path: &Path, manifest: &Manifest, root: &Path) -> Result<usize, RootfsError> {
    let mut archive = File::open(zip_path).map_err(|_| RootfsError::IoFailed)?;
    let index = zip_index(&mut archive)?;
    fs::create_dir_all(root).map_err(|_| RootfsError::IoFailed)?;
    for entry in &manifest.entries {
        let destination = root.join(&entry.path);
        match entry.kind {
            'D' => fs::create_dir_all(&destination).map_err(|_| RootfsError::IoFailed)?,
            'L' => {
                if let Some(parent) = destination.parent() {
                    fs::create_dir_all(parent).map_err(|_| RootfsError::IoFailed)?;
                }
                let target = entry.target.as_deref().ok_or(RootfsError::BadManifest)?;
                if !is_safe_entry_path(target) && !target.starts_with('/') {
                    return Err(RootfsError::UnsafePath);
                }
                if fs::symlink_metadata(&destination).is_err() {
                    symlink(target, &destination).map_err(|_| RootfsError::IoFailed)?;
                }
            }
            'F' => {
                if let Some(parent) = destination.parent() {
                    fs::create_dir_all(parent).map_err(|_| RootfsError::IoFailed)?;
                }
                let info = index.get(&entry.path).ok_or(RootfsError::BadArchive)?;
                let mut file = fs::File::create(&destination).map_err(|_| RootfsError::IoFailed)?;
                extract_zip_entry(&mut archive, *info, &mut file)?;
                file.flush().map_err(|_| RootfsError::IoFailed)?;
                fs::set_permissions(&destination, fs::Permissions::from_mode(entry.mode))
                    .map_err(|_| RootfsError::IoFailed)?;
            }
            _ => return Err(RootfsError::BadManifest),
        }
    }
    Ok(manifest.entries.len())
}

/// Verifies that every manifest file exists with the recorded size.
pub fn is_install_complete(root: &Path, manifest: &Manifest) -> bool {
    manifest.entries.iter().all(|entry| {
        let path: PathBuf = root.join(&entry.path);
        match entry.kind {
            'F' => fs::metadata(path)
                .map(|m| m.len() == entry.size)
                .unwrap_or(false),
            'L' => fs::symlink_metadata(path).is_ok(),
            'D' => fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false),
            _ => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut offsets = Vec::new();
        for (name, content) in entries {
            offsets.push(out.len());
            out.extend_from_slice(&0x04034b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(content);
        }
        let central = out.len();
        for ((name, content), offset) in entries.iter().zip(offsets) {
            out.extend_from_slice(&0x02014b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
        }
        let central_size = out.len() - central;
        out.extend_from_slice(&0x06054b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central_size as u32).to_le_bytes());
        out.extend_from_slice(&(central as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn parses_and_rejects_manifest_paths() {
        let text = "B\t5\nD\tusr\t493\nF\tusr/a\t420\t5\nL\tusr/l\t777\t../a\n";
        let manifest = parse_manifest(text).expect("manifest");
        assert_eq!(manifest.total_bytes, 5);
        assert_eq!(manifest.entries.len(), 3);
        assert_eq!(manifest.entries[1].size, 5);
        assert_eq!(manifest.entries[2].target.as_deref(), Some("../a"));
        assert!(parse_manifest("B\t1\nF\t../evil\t420\t1\n").is_err());
        assert!(parse_manifest("B\t1\nF\t/etc/passwd\t420\t1\n").is_err());
    }

    fn read_zip_bytes(zip: &[u8], name: &str) -> Result<Vec<u8>, RootfsError> {
        let path = std::env::temp_dir().join(format!(
            "piuterm-zip-test-{}-{name}.zip",
            std::process::id()
        ));
        fs::write(&path, zip).map_err(|_| RootfsError::IoFailed)?;
        let mut file = File::open(&path).map_err(|_| RootfsError::IoFailed)?;
        let index = zip_index(&mut file)?;
        let info = index.get(name).ok_or(RootfsError::BadArchive)?;
        let mut out = Vec::new();
        extract_zip_entry(&mut file, *info, &mut out)?;
        let _ = fs::remove_file(&path);
        Ok(out)
    }

    #[test]
    fn deflate_roundtrip_is_readable() {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"compressed").expect("deflate");
        let compressed = encoder.finish().expect("finish");
        let mut zip = Vec::new();
        zip.extend_from_slice(&0x04034b50u32.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&8u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        zip.extend_from_slice(&10u32.to_le_bytes());
        zip.extend_from_slice(&4u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(b"data");
        zip.extend_from_slice(&compressed);
        let central = zip.len();
        zip.extend_from_slice(&0x02014b50u32.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&8u16.to_le_bytes()); // method
        zip.extend_from_slice(&0u16.to_le_bytes()); // time
        zip.extend_from_slice(&0u16.to_le_bytes()); // date
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        zip.extend_from_slice(&10u32.to_le_bytes());
        zip.extend_from_slice(&4u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(b"data");
        let central_size = zip.len() - central;
        zip.extend_from_slice(&0x06054b50u32.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&(central_size as u32).to_le_bytes());
        zip.extend_from_slice(&(central as u32).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(read_zip_bytes(&zip, "data").expect("entry"), b"compressed");
    }

    #[test]
    fn installs_and_verifies_a_tree() {
        let dir = std::env::temp_dir().join(format!("piuterm-rootfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let zip = dir.with_extension("zip");
        let content = b"hello";
        fs::write(&zip, stored_zip(&[("usr/a", content)])).expect("zip fixture");
        let manifest = parse_manifest(&format!(
            "B\t{}\nD\tusr\t493\nF\tusr/a\t420\t{}\nL\tusr/l\t777\ta\n",
            content.len(),
            content.len()
        ))
        .expect("manifest");
        let root = dir.join("root");
        assert_eq!(install(&zip, &manifest, &root).expect("install"), 3);
        assert_eq!(fs::read(root.join("usr/a")).expect("file"), content);
        assert_eq!(
            fs::read_link(root.join("usr/l")).expect("link"),
            Path::new("a")
        );
        assert!(is_install_complete(&root, &manifest));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&zip);
    }
}

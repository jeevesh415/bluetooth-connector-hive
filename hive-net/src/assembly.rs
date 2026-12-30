//! Shared range assembly for split internet/LAN transfers.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use hive_core::crypto::Sha256;

pub fn sanitize(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "received.bin".into()
    } else {
        cleaned
    }
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

pub fn accept_range(
    directory: &Path,
    name: &str,
    size: u64,
    offset: u64,
    data: &[u8],
    sha256: &str,
) -> Result<Option<PathBuf>, String> {
    if offset + data.len() as u64 > size {
        return Err("invalid range".into());
    }
    fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    let safe = sanitize(name);
    let part = directory.join(format!("{safe}.part"));
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .read(true)
            .open(&part)
            .map_err(|e| e.to_string())?;
        file.set_len(size).map_err(|e| e.to_string())?;
        file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        file.write_all(data).map_err(|e| e.to_string())?;
        file.flush().map_err(|e| e.to_string())?;
    }
    commit_written_range(directory, name, size, offset, data.len() as u64, sha256)
}

pub fn commit_written_range(
    directory: &Path,
    name: &str,
    size: u64,
    offset: u64,
    length: u64,
    sha256: &str,
) -> Result<Option<PathBuf>, String> {
    if sha256.len() != 64 {
        return Err("whole-file hash required".into());
    }
    if offset + length > size {
        return Err("invalid range".into());
    }
    fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    let safe = sanitize(name);
    let lock_path = directory.join(format!("{safe}.lock"));
    let _lock = FileLock::acquire(&lock_path)?;
    commit_written_range_unlocked(directory, name, size, offset, length, sha256)
}

pub fn commit_written_range_unlocked(
    directory: &Path,
    name: &str,
    size: u64,
    offset: u64,
    length: u64,
    sha256: &str,
) -> Result<Option<PathBuf>, String> {
    if sha256.len() != 64 {
        return Err("whole-file hash required".into());
    }
    if offset + length > size {
        return Err("invalid range".into());
    }
    let safe = sanitize(name);
    let part = directory.join(format!("{safe}.part"));
    let ranges_path = directory.join(format!("{safe}.ranges"));
    let dest = directory.join(&safe);
    let mut ranges = read_ranges(&ranges_path)?;
    ranges.push((offset, length));
    ranges = merge(ranges);
    write_ranges(&ranges_path, size, sha256, &ranges)?;
    if !complete(&ranges, size) {
        return Ok(None);
    }
    let actual = sha256_file(&part)?;
    if !actual.eq_ignore_ascii_case(sha256) {
        return Err("assembled file hash mismatch".into());
    }
    fs::rename(&part, &dest).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&ranges_path);
    Ok(Some(dest))
}

fn complete(ranges: &[(u64, u64)], size: u64) -> bool {
    if size == 0 {
        return true;
    }
    let mut cursor = 0u64;
    for (offset, length) in ranges {
        if *offset > cursor {
            return false;
        }
        cursor = cursor.max(offset + length);
        if cursor >= size {
            return true;
        }
    }
    cursor >= size
}

fn read_ranges(path: &Path) -> Result<Vec<(u64, u64)>, String> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(a), Some(b)) = (parts.next(), parts.next()) {
            if let (Ok(offset), Ok(length)) = (a.parse(), b.parse()) {
                out.push((offset, length));
            }
        }
    }
    Ok(out)
}

fn write_ranges(path: &Path, size: u64, sha256: &str, ranges: &[(u64, u64)]) -> Result<(), String> {
    let mut out = format!("size {size}\nsha256 {sha256}\n");
    for (offset, length) in ranges {
        out.push_str(&format!("{offset} {length}\n"));
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

fn merge(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|r| r.0);
    let mut out = Vec::new();
    let mut current = ranges[0];
    for next in ranges.into_iter().skip(1) {
        if next.0 <= current.0 + current.1 {
            let end = (current.0 + current.1).max(next.0 + next.1);
            current.1 = end - current.0;
        } else {
            out.push(current);
            current = next;
        }
    }
    out.push(current);
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn with_lock<T>(directory: &Path, name: &str, body: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    let safe = sanitize(name);
    let lock_path = directory.join(format!("{safe}.lock"));
    let _lock = FileLock::acquire(&lock_path)?;
    body()
}

struct FileLock {
    path: PathBuf,
}

impl FileLock {
    fn acquire(path: &Path) -> Result<Self, String> {
        for _ in 0..200 {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(_) => {
                    return Ok(Self {
                        path: path.to_path_buf(),
                    })
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        Err("assembly lock timeout".into())
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_order_halves_finalize_only_after_hash_matches() {
        let dir = std::env::temp_dir().join(format!(
            "hive-assembly-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let data = b"abcdefghij";
        let hash = {
            let mut hasher = Sha256::new();
            hasher.update(data);
            hex(&hasher.finalize())
        };
        assert!(accept_range(&dir, "demo.bin", 10, 5, b"fghij", &hash)
            .unwrap()
            .is_none());
        assert!(!dir.join("demo.bin").exists());
        let done = accept_range(&dir, "demo.bin", 10, 0, b"abcde", &hash)
            .unwrap()
            .expect("complete");
        assert_eq!(fs::read(done).unwrap(), data);
    }

    #[test]
    fn failed_half_does_not_finalize() {
        let dir = std::env::temp_dir().join(format!(
            "hive-assembly-fail-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(accept_range(&dir, "demo.bin", 10, 0, b"abcde", hash)
            .unwrap()
            .is_none());
        assert!(!dir.join("demo.bin").exists());
        assert!(dir.join("demo.bin.part").exists());
    }
}

use crate::cache::CachedMeta;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const META_INDEX_FILE_NAME: &str = ".meta_index.v1";
pub const META_INDEX_MAGIC: &[u8; 8] = b"GBFCMIDX";
pub const META_INDEX_VERSION: u32 = 2;
pub const META_INDEX_SAVE_MIN_INTERVAL: Duration = Duration::from_secs(15);
pub const META_INDEX_DIRTY_THRESHOLD: i64 = 256;

pub fn is_internal_cache_file(name: &str) -> bool {
    name.starts_with("tmp-") || name == META_INDEX_FILE_NAME || name.starts_with(".meta_index.")
}

fn append_len_bytes(dst: &mut Vec<u8>, s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() > 0xFFFF {
        return false;
    }
    dst.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    dst.extend_from_slice(bytes);
    true
}

fn read_len_string(data: &[u8], pos: &mut usize) -> Option<String> {
    if *pos + 2 > data.len() {
        return None;
    }
    let n = u16::from_le_bytes([data[*pos], data[*pos + 1]]) as usize;
    *pos += 2;
    if *pos + n > data.len() {
        return None;
    }
    let s = String::from_utf8(data[*pos..*pos + n].to_vec()).ok()?;
    *pos += n;
    Some(s)
}

pub fn system_time_to_unix_nanos(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos().min(i64::MAX as u128) as i64,
        Err(e) => -(e.duration().as_nanos().min(i64::MAX as u128) as i64),
    }
}

pub fn unix_nanos_to_system_time(nano: i64) -> SystemTime {
    if nano >= 0 {
        UNIX_EPOCH + Duration::from_nanos(nano as u64)
    } else {
        UNIX_EPOCH - Duration::from_nanos(nano.unsigned_abs())
    }
}

pub fn rel_slash_from_cache_root(cache_root: &Path, abs_path: &Path) -> Option<String> {
    let rel = abs_path.strip_prefix(cache_root).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    let slash = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    if slash.is_empty() || slash == "." || slash == ".." || slash.starts_with("..") {
        None
    } else {
        Some(slash)
    }
}

pub fn decode_meta_index_bytes(
    data: &[u8],
    cache_root: &Path,
) -> Result<(Vec<(PathBuf, CachedMeta)>, i64, i64), String> {
    if data.len() < 20 || &data[..8] != META_INDEX_MAGIC {
        return Err("元数据索引头异常，将自动重建索引".to_string());
    }
    let ver = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    if ver != 1 && ver != META_INDEX_VERSION {
        return Err(format!("元数据索引版本不匹配（{}），将自动重建索引", ver));
    }
    let payload_end = data.len() - 4;
    let want_crc = u32::from_le_bytes([
        data[payload_end],
        data[payload_end + 1],
        data[payload_end + 2],
        data[payload_end + 3],
    ]);
    if crc32fast::hash(&data[..payload_end]) != want_crc {
        return Err("元数据索引校验和损坏，已自动回退到磁盘重建".to_string());
    }

    let count = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
    let mut pos = 16usize;
    let payload = &data[..payload_end];
    let fixed_len = if ver == 2 { 33 } else { 25 };

    let mut out = Vec::with_capacity(count as usize);
    let mut total_bytes = 0i64;

    for _ in 0..count {
        let Some(rel_slash) = read_len_string(payload, &mut pos) else {
            return Err("corrupt rel_slash".to_string());
        };
        if rel_slash.is_empty() || rel_slash.starts_with('/') || rel_slash.contains("..") {
            return Err("invalid rel_slash".to_string());
        }
        let Some(raw_url) = read_len_string(payload, &mut pos) else {
            return Err("corrupt url".to_string());
        };
        if raw_url.is_empty() || pos + fixed_len > payload_end {
            return Err("corrupt fixed fields".to_string());
        }

        let hdr_len = u64::from_le_bytes(payload[pos..pos + 8].try_into().unwrap()) as i64;
        let body_size = u64::from_le_bytes(payload[pos + 8..pos + 16].try_into().unwrap()) as i64;
        let mod_nano = u64::from_le_bytes(payload[pos + 16..pos + 24].try_into().unwrap()) as i64;
        let mod_time = unix_nanos_to_system_time(mod_nano);
        let (access_time, flags) = if ver == 2 {
            let acc_nano = u64::from_le_bytes(payload[pos + 24..pos + 32].try_into().unwrap()) as i64;
            let at = if acc_nano > 0 {
                unix_nanos_to_system_time(acc_nano)
            } else {
                mod_time
            };
            (at, payload[pos + 32])
        } else {
            (mod_time, payload[pos + 24])
        };
        pos += fixed_len;

        if hdr_len <= 0 || body_size <= 0 || pos + 2 > payload_end {
            return Err("invalid sizes".to_string());
        }
        let k_count = u16::from_le_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos += 2;
        let mut hdr = BTreeMap::new();
        for _ in 0..k_count {
            let Some(hk) = read_len_string(payload, &mut pos) else {
                return Err("corrupt header key".to_string());
            };
            if pos + 2 > payload_end {
                return Err("corrupt header value count".to_string());
            }
            let v_count = u16::from_le_bytes([payload[pos], payload[pos + 1]]) as usize;
            pos += 2;
            let mut vals = Vec::with_capacity(v_count);
            for _ in 0..v_count {
                let Some(hv) = read_len_string(payload, &mut pos) else {
                    return Err("corrupt header value".to_string());
                };
                vals.push(hv);
            }
            hdr.insert(hk, vals);
        }

        let mut abs_path = cache_root.to_path_buf();
        for seg in rel_slash.split('/') {
            abs_path.push(seg);
        }
        total_bytes += hdr_len + body_size;
        out.push((
            abs_path,
            CachedMeta {
                url: raw_url,
                header: hdr,
                header_len: hdr_len,
                body_size,
                mod_time,
                last_access: access_time,
                loose_query: (flags & 0x01) != 0,
            },
        ));
    }

    if pos != payload_end {
        return Err("trailing bytes in index".to_string());
    }
    let files = out.len() as i64;
    Ok((out, files, total_bytes))
}

pub fn encode_meta_index_bytes(items: &[(&str, &CachedMeta)]) -> Vec<u8> {
    let mut sorted: Vec<(&str, &CachedMeta)> = items.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let mut buf = Vec::with_capacity(16 + sorted.len() * 168 + 4);
    buf.extend_from_slice(META_INDEX_MAGIC);
    buf.extend_from_slice(&META_INDEX_VERSION.to_le_bytes());
    let count_pos = buf.len();
    buf.extend_from_slice(&0u32.to_le_bytes());

    let mut written = 0u32;
    for (rel_path, meta) in sorted {
        let start = buf.len();
        let mut tmp = Vec::with_capacity(168);
        if !append_len_bytes(&mut tmp, rel_path) || !append_len_bytes(&mut tmp, &meta.url) {
            continue;
        }
        let acc = if meta.last_access <= UNIX_EPOCH {
            meta.mod_time
        } else {
            meta.last_access
        };
        tmp.extend_from_slice(&(meta.header_len as u64).to_le_bytes());
        tmp.extend_from_slice(&(meta.body_size as u64).to_le_bytes());
        tmp.extend_from_slice(&(system_time_to_unix_nanos(meta.mod_time) as u64).to_le_bytes());
        tmp.extend_from_slice(&(system_time_to_unix_nanos(acc) as u64).to_le_bytes());
        tmp.push(if meta.loose_query { 0x01 } else { 0x00 });

        if meta.header.len() > 0xFFFF {
            continue;
        }
        tmp.extend_from_slice(&(meta.header.len() as u16).to_le_bytes());
        let mut bad_hdr = false;
        for (hk, vals) in &meta.header {
            if !append_len_bytes(&mut tmp, hk) || vals.len() > 0xFFFF {
                bad_hdr = true;
                break;
            }
            tmp.extend_from_slice(&(vals.len() as u16).to_le_bytes());
            for hv in vals {
                if !append_len_bytes(&mut tmp, hv) {
                    bad_hdr = true;
                    break;
                }
            }
            if bad_hdr {
                break;
            }
        }
        if bad_hdr {
            buf.truncate(start);
            continue;
        }
        buf.extend_from_slice(&tmp);
        written += 1;
    }

    buf[count_pos..count_pos + 4].copy_from_slice(&written.to_le_bytes());
    let sum = crc32fast::hash(&buf);
    buf.extend_from_slice(&sum.to_le_bytes());
    buf
}

pub fn atomic_write_meta_index(cache_root: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::create_dir_all(cache_root)?;
    let tmp_path = cache_root.join(format!("{}.tmp", META_INDEX_FILE_NAME));
    let final_path = cache_root.join(META_INDEX_FILE_NAME);
    fs::write(&tmp_path, bytes)?;
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_meta_index_v2_roundtrip_and_corruption() {
        let dir = std::env::temp_dir().join(format!(
            "gbf-dock-idx-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut hdr = BTreeMap::new();
        hdr.insert("Content-Type".into(), vec!["image/png".into()]);
        hdr.insert("Etag".into(), vec!["\"v1\"".into()]);

        let m1 = CachedMeta {
            url: "https://prd-game-a-granbluefantasy.akamaized.net/a.png".into(),
            header: hdr,
            header_len: 92,
            body_size: 4096,
            mod_time: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            last_access: UNIX_EPOCH + Duration::from_secs(1_700_086_400),
            loose_query: true,
        };
        let encoded = encode_meta_index_bytes(&[("ab/abcdef", &m1)]);
        let (decoded, files, total) = decode_meta_index_bytes(&encoded, &dir).unwrap();
        assert_eq!(files, 1);
        assert_eq!(total, 92 + 4096);
        assert_eq!(decoded[0].0, dir.join("ab").join("abcdef"));
        assert_eq!(decoded[0].1.url, m1.url);
        assert!(decoded[0].1.loose_query);
        assert_eq!(
            system_time_to_unix_nanos(decoded[0].1.last_access),
            1_700_086_400_000_000_000
        );

        let mut corrupt = encoded.clone();
        corrupt[22] ^= 0xFF;
        assert!(decode_meta_index_bytes(&corrupt, &dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

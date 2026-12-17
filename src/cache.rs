use crate::config::{normalize_cdn_shard_url, replace_version_segment};
use crate::meta_index::{
    atomic_write_meta_index, decode_meta_index_bytes, encode_meta_index_bytes,
    rel_slash_from_cache_root, META_INDEX_DIRTY_THRESHOLD, META_INDEX_FILE_NAME,
    META_INDEX_SAVE_MIN_INTERVAL,
};
use crate::ram_cache::SlruCache;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

pub const MAX_ASSET_EVENTS: usize = 80;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetEvent {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub cat: String,
    pub path: String,
    pub bytes: i64,
}

pub struct ActivityRing {
    inner: Mutex<ActivityRingInner>,
}

struct ActivityRingInner {
    seq: i64,
    buf: VecDeque<AssetEvent>,
}

impl ActivityRing {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ActivityRingInner {
                seq: 0,
                buf: VecDeque::with_capacity(MAX_ASSET_EVENTS),
            }),
        }
    }

    pub fn add(&self, kind: &str, cat: &str, path: &str, n_bytes: i64) {
        let mut g = self.inner.lock().expect("activity lock");
        g.seq += 1;
        let seq = g.seq;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if g.buf.len() >= MAX_ASSET_EVENTS {
            g.buf.pop_front();
        }
        g.buf.push_back(AssetEvent {
            id: seq,
            ts,
            kind: kind.to_string(),
            cat: cat.to_string(),
            path: path.to_string(),
            bytes: n_bytes,
        });
    }

    pub fn snapshot(&self) -> Vec<AssetEvent> {
        let g = self.inner.lock().expect("activity lock");
        g.buf.iter().rev().cloned().collect()
    }
}

pub fn short_asset_path(raw_url: &str) -> String {
    let mut p = if let Ok(u) = Url::parse(raw_url) {
        if !u.path().is_empty() {
            u.path().to_string()
        } else {
            raw_url.to_string()
        }
    } else if let Some((before, _)) = raw_url.split_once('?') {
        before.to_string()
    } else {
        raw_url.to_string()
    };
    p = replace_version_segment(&p, "/");
    if !p.starts_with('/') {
        p = format!("/{}", p);
    }
    if p.len() > 96 {
        // Slice at char boundary safely
        let mut cut = p.len() - 92;
        while cut < p.len() && !p.is_char_boundary(cut) {
            cut += 1;
        }
        format!("…/{}", &p[cut..])
    } else {
        p
    }
}

#[derive(Debug, Clone)]
pub struct CachedMeta {
    pub url: String,
    pub header: BTreeMap<String, Vec<String>>,
    pub header_len: i64,
    pub body_size: i64,
    pub mod_time: SystemTime,
    pub last_access: SystemTime,
    pub loose_query: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryMeta {
    pub url: String,
    pub header: BTreeMap<String, Vec<String>>,
    #[serde(rename = "looseQuery", default, skip_serializing_if = "is_false")]
    pub loose_query: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheCategoryStat {
    pub key: String,
    pub label: String,
    pub files: i64,
    pub bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheBreakdownReport {
    pub categories: Vec<CacheCategoryStat>,
    #[serde(rename = "totalBytes")]
    pub total_bytes: i64,
    #[serde(rename = "totalFiles")]
    pub total_files: i64,
}

pub const CACHE_CATEGORIES: &[(&str, &str)] = &[
    ("image", "角色立绘与图像"),
    ("audio", "音频与语音"),
    ("script", "脚本与战斗动画"),
    ("data", "配置与字体数据"),
    ("other", "其他静态资源"),
];

pub fn cache_category_label(key: &str) -> Option<&'static str> {
    CACHE_CATEGORIES
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, l)| *l)
}

pub fn canonical_header_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper_next = true;
    for b in name.bytes() {
        let ch = b as char;
        if upper_next {
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch.to_ascii_lowercase());
        }
        if ch == '-' {
            upper_next = true;
        }
    }
    out
}

pub fn header_first<'a>(hdr: &'a BTreeMap<String, Vec<String>>, name: &str) -> &'a str {
    for (k, vv) in hdr {
        if k.eq_ignore_ascii_case(name) {
            if let Some(first) = vv.first() {
                return first.as_str();
            }
        }
    }
    ""
}

pub fn is_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

pub fn copy_http_headers_to_map(src: &HeaderMap, skip: &[&str]) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in src.iter() {
        let raw_name = k.as_str();
        if is_hop_header(raw_name) || skip.iter().any(|s| s.eq_ignore_ascii_case(raw_name)) {
            continue;
        }
        if let Ok(val) = v.to_str() {
            let cname = canonical_header_name(raw_name);
            out.entry(cname).or_default().push(val.to_string());
        }
    }
    out
}

pub fn apply_map_headers(dst: &mut HeaderMap, src: &BTreeMap<String, Vec<String>>) {
    for (k, vv) in src {
        if is_hop_header(k) {
            continue;
        }
        let Ok(name) = HeaderName::from_bytes(k.as_bytes()) else {
            continue;
        };
        for val in vv {
            if let Ok(hv) = HeaderValue::from_str(val) {
                dst.append(name.clone(), hv);
            }
        }
    }
}

pub fn classify_asset_url(raw_url: &str, hdr: &BTreeMap<String, Vec<String>>) -> &'static str {
    let u_path = Url::parse(raw_url)
        .ok()
        .map(|u| u.path().to_string())
        .unwrap_or_else(|| {
            raw_url
                .split_once('?')
                .map(|(a, _)| a.to_string())
                .unwrap_or_else(|| raw_url.to_string())
        });
    let ext = Path::new(&u_path)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    match ext.as_str() {
        ".png" | ".jpg" | ".jpeg" | ".webp" | ".gif" | ".svg" | ".bmp" | ".ico" => return "image",
        ".mp3" | ".ogg" | ".m4a" | ".wav" | ".aac" | ".flac" => return "audio",
        ".js" | ".mjs" | ".cjs" | ".css" | ".wasm" | ".atlas" | ".skel" => return "script",
        ".json" | ".woff" | ".woff2" | ".ttf" | ".otf" | ".eot" | ".xml" | ".txt" | ".csv" => {
            return "data"
        }
        _ => {}
    }
    let ct = header_first(hdr, "Content-Type").to_ascii_lowercase();
    if ct.starts_with("image/") {
        "image"
    } else if ct.starts_with("audio/") {
        "audio"
    } else if ct.contains("javascript") || ct.contains("css") {
        "script"
    } else if ct.contains("json") || ct.contains("font") {
        "data"
    } else {
        "other"
    }
}

pub fn is_open_range_from_zero(range_hdr: &str) -> bool {
    range_hdr.trim().eq_ignore_ascii_case("bytes=0-")
}

pub fn urls_match_for_cache(cached_url: &str, target: &str, loose_query: bool) -> bool {
    let c_norm = normalize_cdn_shard_url(cached_url);
    let t_norm = normalize_cdn_shard_url(target);
    if c_norm == t_norm {
        return true;
    }
    if !loose_query {
        return false;
    }
    let c_base = c_norm.split_once('?').map(|(a, _)| a).unwrap_or(&c_norm);
    let t_base = t_norm.split_once('?').map(|(a, _)| a).unwrap_or(&t_norm);
    !c_base.is_empty() && c_base == t_base
}

pub fn inm_matches(inm: &str, etag: &str) -> bool {
    fn trim_tag(s: &str) -> &str {
        let s = s.trim();
        s.strip_prefix("W/").unwrap_or(s)
    }
    if inm.is_empty() || etag.is_empty() {
        return false;
    }
    let want = trim_tag(etag);
    for part in inm.split(',') {
        let p = part.trim();
        if p == "*" || trim_tag(p) == want {
            return true;
        }
    }
    false
}

pub fn is_image_magic(head: &[u8]) -> bool {
    if head.len() >= 8 && &head[..8] == b"\x89PNG\r\n\x1a\n" {
        return true;
    }
    if head.len() >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF {
        return true;
    }
    if head.len() >= 6 && (&head[..6] == b"GIF87a" || &head[..6] == b"GIF89a") {
        return true;
    }
    if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return true;
    }
    false
}

pub fn validate_asset_bytes(
    url_path: &str,
    hdr: &BTreeMap<String, Vec<String>>,
    head: &[u8],
    at_eof: bool,
) -> Result<(), String> {
    if at_eof && head.is_empty() {
        return Err("空响应 (0 字节)".to_string());
    }
    let ext = Path::new(url_path)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    let without_bom = head.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(head);
    let trim_start = without_bom
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(without_bom.len());
    let trimmed = &without_bom[trim_start..];

    if ext != ".html" && ext != ".htm" {
        let ct = header_first(hdr, "Content-Type").to_ascii_lowercase();
        if ct.contains("text/html") || ct.contains("application/xhtml") {
            return Err(format!("疑似错误网页 ({})", ct));
        }
        let low_prefix: String = trimmed
            .iter()
            .take(16)
            .map(|&b| (b as char).to_ascii_lowercase())
            .collect();
        if low_prefix.starts_with("<!doctype html")
            || low_prefix.starts_with("<html")
            || low_prefix.starts_with("<head")
            || low_prefix.starts_with("<body")
        {
            return Err("响应正文为 HTML 错误页".to_string());
        }
    }

    if head.is_empty() {
        return Ok(());
    }

    match ext.as_str() {
        ".png" | ".jpg" | ".jpeg" | ".gif" | ".webp" => {
            if !is_image_magic(head) {
                return Err("图片文件头校验失败".to_string());
            }
        }
        ".woff" => {
            if head.len() < 4 || &head[..4] != b"wOFF" {
                return Err("WOFF 文件头校验失败".to_string());
            }
        }
        ".woff2" => {
            if head.len() < 4 || &head[..4] != b"wOF2" {
                return Err("WOFF2 文件头校验失败".to_string());
            }
        }
        ".ogg" => {
            if head.len() < 4 || &head[..4] != b"OggS" {
                return Err("OGG 文件头校验失败".to_string());
            }
        }
        ".json" => {
            if trimmed.is_empty() || (trimmed[0] != b'{' && trimmed[0] != b'[') {
                return Err("JSON 语法头校验失败".to_string());
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn is_hex_shard_dir(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_cache_entry_filename(shard: &str, name: &str) -> bool {
    is_hex_shard_dir(shard)
        && name.len() == 64
        && name.starts_with(shard)
        && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_owned_temp_filename(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("tmp-") else {
        return false;
    };
    let rest = rest.strip_prefix("imp-").unwrap_or(rest);
    let Some((a, b)) = rest.split_once('-') else {
        return false;
    };
    !a.is_empty()
        && !b.is_empty()
        && a.bytes().all(|c| c.is_ascii_digit())
        && b.bytes().all(|c| c.is_ascii_digit())
}

fn walk_owned_cache_entries<F: FnMut(PathBuf, fs::Metadata, bool)>(root: &Path, mut cb: F) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for shard_ent in rd.flatten() {
        if !shard_ent.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let shard_name = shard_ent.file_name().to_string_lossy().into_owned();
        if !is_hex_shard_dir(&shard_name) {
            continue;
        }
        let Ok(shard_rd) = fs::read_dir(shard_ent.path()) else {
            continue;
        };
        for ent in shard_rd.flatten() {
            if !ent.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            let Ok(md) = ent.metadata() else {
                continue;
            };
            let fname = ent.file_name().to_string_lossy().into_owned();
            if is_cache_entry_filename(&shard_name, &fname) {
                cb(ent.path(), md, false);
            } else if is_owned_temp_filename(&fname) {
                cb(ent.path(), md, true);
            }
        }
    }
}

pub fn cache_path(cache_root: &Path, target: &str) -> PathBuf {
    let norm = normalize_cdn_shard_url(target);
    let key = norm.split_once('?').map(|(a, _)| a).unwrap_or(&norm);
    let normalized_ver = replace_version_segment(key, "/*/");
    let sum = Sha256::digest(normalized_ver.as_bytes());
    let name = hex::encode(sum);
    cache_root.join(&name[..2]).join(&name)
}

pub fn legacy_cache_path(cache_root: &Path, target: &str) -> PathBuf {
    let key = target.split_once('?').map(|(a, _)| a).unwrap_or(target);
    let normalized_ver = replace_version_segment(key, "/*/");
    let sum = Sha256::digest(normalized_ver.as_bytes());
    let name = hex::encode(sum);
    cache_root.join(&name[..2]).join(&name)
}

pub fn parse_single_byte_range(range_hdr: &str, total_len: u64) -> Result<(u64, u64), ()> {
    let s = range_hdr.trim();
    let spec = s
        .strip_prefix("bytes=")
        .or_else(|| s.strip_prefix("BYTES="))
        .ok_or(())?;
    if spec.contains(',') {
        return Err(());
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(())?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if total_len == 0 {
        return Err(());
    }
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = total_len.saturating_sub(suffix);
        return Ok((start, total_len - 1));
    }
    let start: u64 = start_s.parse().map_err(|_| ())?;
    if start >= total_len {
        return Err(());
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        let parsed: u64 = end_s.parse().map_err(|_| ())?;
        if parsed < start {
            return Err(());
        }
        parsed.min(total_len - 1)
    };
    Ok((start, end))
}

pub fn read_file_line_and_head(path: &Path) -> Option<(EntryMeta, usize, i64, [u8; 512], usize, SystemTime)> {
    let md = fs::metadata(path).ok()?;
    let file_size = md.len() as i64;
    let mod_time = md.modified().unwrap_or(UNIX_EPOCH);
    let f = File::open(path).ok()?;
    let mut reader = BufReader::with_capacity(1024, f);
    let mut line = Vec::new();
    let n_line = reader.read_until(b'\n', &mut line).ok()?;
    if n_line == 0 || !line.ends_with(b"\n") {
        return None;
    }
    let meta: EntryMeta = serde_json::from_slice(&line).ok()?;
    if meta.url.is_empty() {
        return None;
    }
    let body_size = file_size - n_line as i64;
    if body_size <= 0 {
        return None;
    }
    let mut head = [0u8; 512];
    let mut hn = 0usize;
    while hn < head.len() {
        match reader.read(&mut head[hn..]) {
            Ok(0) => break,
            Ok(k) => hn += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    Some((meta, n_line, body_size, head, hn, mod_time))
}

pub fn read_file_section(path: &Path, offset: u64, len: usize) -> std::io::Result<Bytes> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)?;
    Ok(Bytes::from(buf))
}

pub struct CacheStore {
    pub default_root: PathBuf,
    pub cache_root: RwLock<PathBuf>,
    pub meta_idx: RwLock<HashMap<PathBuf, CachedMeta>>,
    pub ram: SlruCache,
    pub meta_idx_ready: AtomicBool,
    pub meta_idx_dirty: AtomicBool,
    pub meta_idx_writes: AtomicI64,
    pub meta_last_saved: AtomicI64,
    pub meta_save_scheduled: AtomicBool,
    pub meta_save_mu: Mutex<()>,
    pub usage_mu: Mutex<()>,
    pub cached_files: AtomicI64,
    pub cached_bytes: AtomicI64,
}

impl CacheStore {
    pub fn new(default_root: PathBuf, max_ram_bytes: i64, max_ram_item_bytes: i64) -> Self {
        Self {
            default_root: default_root.clone(),
            cache_root: RwLock::new(default_root),
            meta_idx: RwLock::new(HashMap::new()),
            ram: SlruCache::new(max_ram_bytes, max_ram_item_bytes),
            meta_idx_ready: AtomicBool::new(false),
            meta_idx_dirty: AtomicBool::new(false),
            meta_idx_writes: AtomicI64::new(0),
            meta_last_saved: AtomicI64::new(0),
            meta_save_scheduled: AtomicBool::new(false),
            meta_save_mu: Mutex::new(()),
            usage_mu: Mutex::new(()),
            cached_files: AtomicI64::new(0),
            cached_bytes: AtomicI64::new(0),
        }
    }

    pub fn get_cache_root(&self) -> PathBuf {
        self.cache_root.read().expect("cache_root lock").clone()
    }

    pub fn load_meta_index(&self, log_cb: &dyn Fn(&str)) -> Option<(i64, i64)> {
        let root = self.get_cache_root();
        let idx_path = root.join(META_INDEX_FILE_NAME);
        let data = fs::read(&idx_path).ok()?;
        match decode_meta_index_bytes(&data, &root) {
            Ok((entries, files, total_bytes)) => {
                let mut map = HashMap::with_capacity(entries.len());
                for (p, cm) in entries {
                    map.insert(p, cm);
                }
                *self.meta_idx.write().expect("meta_idx lock") = map;
                self.cached_files.store(files, Ordering::Relaxed);
                self.cached_bytes.store(total_bytes, Ordering::Relaxed);
                self.meta_idx_ready.store(true, Ordering::Relaxed);
                self.meta_idx_dirty.store(false, Ordering::Relaxed);
                self.meta_idx_writes.store(0, Ordering::Relaxed);
                Some((files, total_bytes))
            }
            Err(msg) => {
                log_cb(&format!("{}：{}", msg, idx_path.display()));
                None
            }
        }
    }

    pub fn bootstrap_meta_index(&self) {
        let root = self.get_cache_root();
        let mut files = 0i64;
        let mut size = 0i64;
        let mut added = 0i64;
        if root.exists() {
            walk_owned_cache_entries(&root, |p, md, is_temp| {
                if is_temp {
                    if md
                        .modified()
                        .ok()
                        .and_then(|m| m.elapsed().ok())
                        .is_some_and(|e| e > Duration::from_secs(3600))
                    {
                        let _ = fs::remove_file(&p);
                    }
                    return;
                }
                files += 1;
                size += md.len() as i64;
                if self.meta_idx.read().expect("meta_idx").contains_key(&p) {
                    return;
                }
                if let Some((meta, hdr_len, body_size, _, _, mod_time)) = read_file_line_and_head(&p)
                {
                    self.meta_idx.write().expect("meta_idx").insert(
                        p,
                        CachedMeta {
                            url: meta.url,
                            header: meta.header,
                            header_len: hdr_len as i64,
                            body_size,
                            mod_time,
                            last_access: mod_time,
                            loose_query: meta.loose_query,
                        },
                    );
                    added += 1;
                }
            });
        }
        self.cached_files.store(files, Ordering::Relaxed);
        self.cached_bytes.store(size, Ordering::Relaxed);
        self.meta_idx_ready.store(true, Ordering::Relaxed);
        if added > 0 || (files > 0 && !root.join(META_INDEX_FILE_NAME).exists()) {
            let _ = self.save_meta_index();
        }
    }

    pub fn save_meta_index(&self) -> Result<(), String> {
        let root = self.get_cache_root();
        if root.as_os_str().is_empty() {
            return Ok(());
        }
        let _guard = self.meta_save_mu.lock().expect("meta_save_mu");
        let snapshot: Vec<(String, CachedMeta)> = {
            let rd = self.meta_idx.read().expect("meta_idx");
            rd.iter()
                .filter_map(|(abs_path, cm)| {
                    if cm.url.is_empty() || cm.header_len <= 0 || cm.body_size <= 0 {
                        return None;
                    }
                    let rel = rel_slash_from_cache_root(&root, abs_path)?;
                    Some((rel, cm.clone()))
                })
                .collect()
        };
        let refs: Vec<(&str, &CachedMeta)> = snapshot
            .iter()
            .map(|(rel, cm)| (rel.as_str(), cm))
            .collect();
        let bytes = encode_meta_index_bytes(&refs);
        atomic_write_meta_index(&root, &bytes).map_err(|e| format!("保存元数据索引失败：{}", e))?;
        self.meta_idx_dirty.store(false, Ordering::Relaxed);
        self.meta_idx_writes.store(0, Ordering::Relaxed);
        let now_ns = crate::meta_index::system_time_to_unix_nanos(SystemTime::now());
        self.meta_last_saved.store(now_ns, Ordering::Relaxed);
        self.meta_idx_ready.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn should_spawn_meta_save(&self) -> bool {
        self.meta_idx_dirty.store(true, Ordering::Relaxed);
        if self.meta_idx_writes.fetch_add(1, Ordering::Relaxed) + 1 < META_INDEX_DIRTY_THRESHOLD {
            return false;
        }
        let last = self.meta_last_saved.load(Ordering::Relaxed);
        if last > 0 {
            let last_t = crate::meta_index::unix_nanos_to_system_time(last);
            if last_t
                .elapsed()
                .is_ok_and(|d| d < META_INDEX_SAVE_MIN_INTERVAL)
            {
                return false;
            }
        }
        if self
            .meta_save_scheduled
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.meta_idx_writes.store(0, Ordering::Relaxed);
            return true;
        }
        false
    }

    pub fn flush_meta_index(&self) {
        if !self.meta_idx_dirty.load(Ordering::Relaxed) {
            let root = self.get_cache_root();
            if self.cached_files.load(Ordering::Relaxed) == 0
                || root.join(META_INDEX_FILE_NAME).exists()
            {
                return;
            }
        }
        let _ = self.save_meta_index();
    }

    pub fn scan_cache_usage(&self) -> (i64, i64) {
        let root = self.get_cache_root();
        let mut files = 0i64;
        let mut size = 0i64;
        if root.exists() {
            walk_owned_cache_entries(&root, |p, md, is_temp| {
                if is_temp {
                    if md
                        .modified()
                        .ok()
                        .and_then(|m| m.elapsed().ok())
                        .is_some_and(|e| e > Duration::from_secs(3600))
                    {
                        let _ = fs::remove_file(&p);
                    }
                    return;
                }
                files += 1;
                size += md.len() as i64;
            });
        }
        self.cached_files.store(files, Ordering::Relaxed);
        self.cached_bytes.store(size, Ordering::Relaxed);
        self.meta_idx_ready.store(true, Ordering::Relaxed);
        (files, size)
    }

    pub fn clear_cache(&self) -> Result<(), String> {
        let _g = self.usage_mu.lock().expect("usage_mu");
        let root = self.get_cache_root();
        if root.exists() {
            let mut first_err: Option<std::io::Error> = None;
            let mut record_err = |e: std::io::Error| {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            };
            match fs::read_dir(&root) {
                Ok(rd) => {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let Ok(ft) = ent.file_type() else {
                            continue;
                        };
                        let name = ent.file_name().to_string_lossy().into_owned();
                        if ft.is_file() {
                            if name == META_INDEX_FILE_NAME || name.starts_with(".meta_index.") {
                                if let Err(e) = fs::remove_file(&p) {
                                    record_err(e);
                                }
                            }
                            continue;
                        }
                        if ft.is_dir() && is_hex_shard_dir(&name) {
                            if let Ok(shard_rd) = fs::read_dir(&p) {
                                for sub in shard_rd.flatten() {
                                    if !sub.file_type().is_ok_and(|t| t.is_file()) {
                                        continue;
                                    }
                                    let fname = sub.file_name().to_string_lossy().into_owned();
                                    if is_cache_entry_filename(&name, &fname)
                                        || is_owned_temp_filename(&fname)
                                    {
                                        if let Err(e) = fs::remove_file(sub.path()) {
                                            record_err(e);
                                        }
                                    }
                                }
                            }
                            let _ = fs::remove_dir(&p);
                        }
                    }
                }
                Err(e) => {
                    drop(_g);
                    self.scan_cache_usage();
                    return Err(format!("清空缓存失败：{}", e));
                }
            }
            if let Some(e) = first_err {
                drop(_g);
                self.scan_cache_usage();
                return Err(format!("清空缓存失败：{}", e));
            }
        }
        self.cached_files.store(0, Ordering::Relaxed);
        self.cached_bytes.store(0, Ordering::Relaxed);
        self.ram.clear();
        self.meta_idx.write().expect("meta_idx").clear();
        self.meta_idx_dirty.store(false, Ordering::Relaxed);
        self.meta_idx_ready.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn inspect_cache(&self) -> Result<(i64, i64, i64), String> {
        Ok(self.scan_cache_health(false))
    }

    pub fn scan_cache_health(&self, read_only: bool) -> (i64, i64, i64) {
        let root = self.get_cache_root();
        if !root.exists() {
            return (0, 0, 0);
        }
        let mut checked = 0i64;
        let mut bad = 0i64;
        let mut bad_bytes = 0i64;

        walk_owned_cache_entries(&root, |p, md, is_temp| {
            if is_temp {
                if !read_only
                    && md
                        .modified()
                        .ok()
                        .and_then(|m| m.elapsed().ok())
                        .is_some_and(|e| e > Duration::from_secs(300))
                    && fs::remove_file(&p).is_ok()
                {
                    bad_bytes += md.len() as i64;
                }
                return;
            }

            checked += 1;
            let parsed = read_file_line_and_head(&p);
            let mut corrupt = parsed.is_none();
            if let Some((ref meta, _, body_size, ref head, hn, _)) = parsed {
                if let Ok(u) = Url::parse(&meta.url) {
                    if validate_asset_bytes(
                        u.path(),
                        &meta.header,
                        &head[..hn],
                        body_size <= hn as i64,
                    )
                    .is_err()
                    {
                        corrupt = true;
                    }
                } else {
                    corrupt = true;
                }
            }
            if corrupt {
                if read_only {
                    bad += 1;
                    bad_bytes += md.len() as i64;
                } else {
                    let rm_ok = {
                        let _g = self.usage_mu.lock().expect("usage_mu");
                        fs::remove_file(&p).is_ok()
                    };
                    if rm_ok {
                        self.meta_idx.write().expect("meta_idx").remove(&p);
                        self.ram.delete(&p.to_string_lossy());
                        self.meta_idx_dirty.store(true, Ordering::Relaxed);
                        bad += 1;
                        bad_bytes += md.len() as i64;
                        if let Some(parent) = p.parent() {
                            let _ = fs::remove_dir(parent);
                        }
                    }
                }
            } else if !read_only {
                if let Some((meta, hdr_len, body_size, _, _, mod_time)) = parsed {
                    self.meta_idx.write().expect("meta_idx").insert(
                        p,
                        CachedMeta {
                            url: meta.url,
                            header: meta.header,
                            header_len: hdr_len as i64,
                            body_size,
                            mod_time,
                            last_access: mod_time,
                            loose_query: meta.loose_query,
                        },
                    );
                    self.meta_idx_dirty.store(true, Ordering::Relaxed);
                }
            }
        });
        if !read_only {
            self.scan_cache_usage();
        }
        (checked, bad, bad_bytes)
    }

    pub fn prune_cold_cache(&self, max_age: Duration) -> Result<(i64, i64), String> {
        let root = self.get_cache_root();
        if !root.exists() || max_age.is_zero() {
            return Ok((0, 0));
        }
        let now = SystemTime::now();
        let mut removed = 0i64;
        let mut reclaimed = 0i64;

        walk_owned_cache_entries(&root, |p, md, is_temp| {
            if is_temp {
                return;
            }
            let mod_t = md.modified().unwrap_or(UNIX_EPOCH);
            let last_used = self
                .meta_idx
                .read()
                .expect("meta_idx")
                .get(&p)
                .map(|cm| cm.last_access.max(cm.mod_time))
                .unwrap_or(mod_t);
            let age = now.duration_since(last_used).unwrap_or(Duration::ZERO);
            if age > max_age {
                let rm_ok = {
                    let _g = self.usage_mu.lock().expect("usage_mu");
                    fs::remove_file(&p).is_ok()
                };
                if rm_ok {
                    self.meta_idx.write().expect("meta_idx").remove(&p);
                    self.ram.delete(&p.to_string_lossy());
                    self.meta_idx_dirty.store(true, Ordering::Relaxed);
                    removed += 1;
                    reclaimed += md.len() as i64;
                    if let Some(parent) = p.parent() {
                        let _ = fs::remove_dir(parent);
                    }
                }
            }
        });
        self.scan_cache_usage();
        Ok((removed, reclaimed))
    }

    pub fn cache_breakdown(&self) -> CacheBreakdownReport {
        let mut stats: HashMap<&'static str, CacheCategoryStat> = HashMap::new();
        for &(key, label) in CACHE_CATEGORIES {
            stats.insert(
                key,
                CacheCategoryStat {
                    key: key.to_string(),
                    label: label.to_string(),
                    files: 0,
                    bytes: 0,
                },
            );
        }
        let mut total_files = 0i64;
        let mut total_bytes = 0i64;
        let root = self.get_cache_root();
        if root.exists() {
            walk_owned_cache_entries(&root, |p, md, is_temp| {
                if is_temp {
                    return;
                }
                let cat =
                    self.category_for_file(&p, md.len() as i64, md.modified().unwrap_or(UNIX_EPOCH));
                if let Some(st) = stats.get_mut(cat) {
                    st.files += 1;
                    st.bytes += md.len() as i64;
                }
                total_files += 1;
                total_bytes += md.len() as i64;
            });
        }
        let categories = CACHE_CATEGORIES
            .iter()
            .filter_map(|(k, _)| stats.remove(k))
            .collect();
        CacheBreakdownReport {
            categories,
            total_bytes,
            total_files,
        }
    }

    fn category_for_file(&self, path: &Path, file_size: i64, mod_time: SystemTime) -> &'static str {
        if let Some(cm) = self.meta_idx.read().expect("meta_idx").get(path) {
            if file_size == cm.header_len + cm.body_size {
                return classify_asset_url(&cm.url, &cm.header);
            }
        }
        if let Some((meta, hdr_len, body_size, _, _, _)) = read_file_line_and_head(path) {
            let cat = classify_asset_url(&meta.url, &meta.header);
            self.meta_idx.write().expect("meta_idx").insert(
                path.to_path_buf(),
                CachedMeta {
                    url: meta.url,
                    header: meta.header,
                    header_len: hdr_len as i64,
                    body_size,
                    mod_time,
                    last_access: mod_time,
                    loose_query: meta.loose_query,
                },
            );
            self.meta_idx_dirty.store(true, Ordering::Relaxed);
            return cat;
        }
        "other"
    }

    pub fn clear_cache_category(&self, category: &str) -> Result<(i64, i64, String), String> {
        let Some(label) = cache_category_label(category) else {
            return Err(format!("未知缓存分类：{}", category));
        };
        let root = self.get_cache_root();
        if !root.exists() {
            return Ok((0, 0, label.to_string()));
        }
        let mut removed = 0i64;
        let mut reclaimed = 0i64;

        walk_owned_cache_entries(&root, |p, md, is_temp| {
            if is_temp {
                return;
            }
            let cat =
                self.category_for_file(&p, md.len() as i64, md.modified().unwrap_or(UNIX_EPOCH));
            if cat != category {
                return;
            }
            let rm_ok = {
                let _g = self.usage_mu.lock().expect("usage_mu");
                fs::remove_file(&p).is_ok()
            };
            if rm_ok {
                self.meta_idx.write().expect("meta_idx").remove(&p);
                self.ram.delete(&p.to_string_lossy());
                self.meta_idx_dirty.store(true, Ordering::Relaxed);
                removed += 1;
                reclaimed += md.len() as i64;
                if let Some(parent) = p.parent() {
                    let _ = fs::remove_dir(parent);
                }
            }
        });
        self.scan_cache_usage();
        Ok((removed, reclaimed, label.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_asset_bytes_and_magic() {
        let hdr_png = BTreeMap::new();
        assert!(validate_asset_bytes("/assets/a.png", &hdr_png, b"\x89PNG\r\n\x1a\n123", true).is_ok());
        // Cross-tolerant JPEG bytes with .png URL
        assert!(validate_asset_bytes("/assets/a.png", &hdr_png, b"\xFF\xD8\xFF\xE0123", true).is_ok());
        // Empty response rejected
        assert!(validate_asset_bytes("/assets/a.png", &hdr_png, b"", true).is_err());
        // HTML error page at .png URL rejected
        assert!(validate_asset_bytes("/assets/a.png", &hdr_png, b"<!DOCTYPE html><html>", true).is_err());
        // HTML Content-Type rejected for non-html extension
        let mut html_hdr = BTreeMap::new();
        html_hdr.insert("Content-Type".into(), vec!["text/html; charset=utf-8".into()]);
        assert!(validate_asset_bytes("/assets/a.js", &html_hdr, b"var x=1;", true).is_err());
        // JSON check
        assert!(validate_asset_bytes("/assets/a.json", &hdr_png, b"{\"ok\":true}", true).is_ok());
        assert!(validate_asset_bytes("/assets/a.json", &hdr_png, b"<html>", true).is_err());
    }

    #[test]
    fn test_byte_range_parsing() {
        assert_eq!(parse_single_byte_range("bytes=0-", 100), Ok((0, 99)));
        assert_eq!(parse_single_byte_range("bytes=10-19", 100), Ok((10, 19)));
        assert_eq!(parse_single_byte_range("bytes=90-500", 100), Ok((90, 99)));
        assert_eq!(parse_single_byte_range("bytes=-10", 100), Ok((90, 99)));
        assert!(parse_single_byte_range("bytes=100-", 100).is_err());
        assert!(parse_single_byte_range("bytes=20-10", 100).is_err());
    }

    #[test]
    fn test_cache_maintenance_preserves_non_cache_files() {
        let dir = std::env::temp_dir().join(format!("gbf-dock-safe-maint-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let store = CacheStore::new(dir.clone(), 1024 * 1024, 256 * 1024);

        // User files at cache root, inside arbitrary subdir, AND even inside a 2-hex subdir
        let user_root_doc = dir.join("important-notes.txt");
        let user_nested_dir = dir.join("MyPhotos");
        let user_nested_file = user_nested_dir.join("vacation.jpg");
        let shard_user_file = dir.join("ab").join("user_photo.jpg");
        let shard_user_tmp_like = dir.join("ab").join("tmp-readme.txt");
        fs::create_dir_all(&user_nested_dir).unwrap();
        fs::create_dir_all(dir.join("ab")).unwrap();
        fs::write(&user_root_doc, b"keep root doc").unwrap();
        fs::write(&user_nested_file, b"keep photo").unwrap();
        fs::write(&shard_user_file, b"keep inside shard").unwrap();
        fs::write(&shard_user_tmp_like, b"keep user tmp-named text").unwrap();

        // One valid GBF cache entry (PNG in shard `ab`) and one corrupt owned cache entry
        let valid_hash = format!("ab{}", "1".repeat(62));
        let valid_path = dir.join("ab").join(&valid_hash);
        let mut valid_buf = Vec::new();
        valid_buf.extend_from_slice(
            br#"{"url":"https://prd-game-a-granbluefantasy.akamaized.net/assets_en/img/sp/hero.png","header":{"Content-Type":["image/png"]}}"#,
        );
        valid_buf.push(b'\n');
        valid_buf.extend_from_slice(b"\x89PNG\r\n\x1a\nOKDATA");
        fs::write(&valid_path, valid_buf).unwrap();

        let corrupt_hash = format!("cd{}", "2".repeat(62));
        let corrupt_path = dir.join("cd").join(&corrupt_hash);
        fs::create_dir_all(corrupt_path.parent().unwrap()).unwrap();
        fs::write(&corrupt_path, b"corrupt-payload-without-json-header").unwrap();

        // scan_cache_usage only counts the 2 owned cache entries
        let (files, _) = store.scan_cache_usage();
        assert_eq!(files, 2);

        // inspect_cache deletes ONLY the corrupt owned cache entry; user files stay untouched
        let (checked, bad, _) = store.inspect_cache().unwrap();
        assert_eq!(checked, 2);
        assert_eq!(bad, 1);
        assert!(!corrupt_path.exists());
        assert!(valid_path.exists());
        assert!(user_root_doc.exists());
        assert!(user_nested_file.exists());
        assert!(shard_user_file.exists());
        assert!(shard_user_tmp_like.exists());

        // clear_cache deletes valid owned cache entries & .meta_index.v1, preserves all user files
        store.clear_cache().unwrap();
        assert!(!valid_path.exists());
        assert!(!dir.join(META_INDEX_FILE_NAME).exists());
        assert!(user_root_doc.exists());
        assert!(user_nested_file.exists());
        assert!(shard_user_file.exists());
        assert!(shard_user_tmp_like.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}

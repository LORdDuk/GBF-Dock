use crate::cache::{
    cache_path, canonical_header_name, is_hop_header, read_file_line_and_head,
    validate_asset_bytes, CacheStore, CachedMeta, EntryMeta,
};
use crate::config::{
    clean_abs_path, is_asset_host, is_same_or_nested_path, normalize_cdn_shard_url,
    user_home_dir, version_segment_regex,
};
use crate::meta_index::is_internal_cache_file;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImportPreview {
    pub path: String,
    #[serde(rename = "resolvedPath")]
    pub resolved_path: String,
    pub format: String,
    #[serde(rename = "validFiles")]
    pub valid_files: i64,
    #[serde(rename = "validBytes")]
    pub valid_bytes: i64,
    #[serde(rename = "newFiles")]
    pub new_files: i64,
    #[serde(rename = "updatableFiles")]
    pub updatable_files: i64,
    #[serde(rename = "skippedFiles")]
    pub skipped_files: i64,
    #[serde(rename = "invalidFiles")]
    pub invalid_files: i64,
    #[serde(rename = "willCopyBytes")]
    pub will_copy_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImportResult {
    #[serde(rename = "resolvedPath")]
    pub resolved_path: String,
    pub format: String,
    pub added: i64,
    pub updated: i64,
    pub skipped: i64,
    pub invalid: i64,
    #[serde(rename = "copiedBytes")]
    pub copied_bytes: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub cancelled: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImportProgress {
    pub running: bool,
    pub done: bool,
    pub cancelled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub stage: String,
    pub processed: i64,
    pub total: i64,
    pub added: i64,
    pub updated: i64,
    pub skipped: i64,
    pub invalid: i64,
    #[serde(rename = "copiedBytes")]
    pub copied_bytes: i64,
    #[serde(rename = "totalCopyBytes")]
    pub total_copy_bytes: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ImportResult>,
}

struct InspectedImport {
    src_path: PathBuf,
    url: String,
    hdr: BTreeMap<String, Vec<String>>,
    loose_query: bool,
    header_len: u64,
    body_size: i64,
    mod_time: SystemTime,
}

pub fn normalize_import_strategy(s: &str) -> &'static str {
    match s.trim().to_ascii_lowercase().as_str() {
        "skip" => "skip",
        "overwrite" => "overwrite",
        _ => "newer",
    }
}

fn canonical_path_key(p: &Path) -> String {
    let abs = clean_abs_path(p);
    let resolved = fs::canonicalize(&abs).unwrap_or(abs);
    let s = resolved.to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s
    }
}

pub fn extract_version_timestamp(raw_url: &str) -> i64 {
    if let Some(m) = version_segment_regex().find(raw_url) {
        let trimmed = m.as_str().trim_matches('/');
        if let Ok(v) = trimmed.parse::<i64>() {
            return v;
        }
    }
    if let Ok(u) = Url::parse(raw_url) {
        for (_, val) in u.query_pairs() {
            if val.len() == 10 && val.starts_with('1') {
                if let Ok(v) = val.parse::<i64>() {
                    return v;
                }
            }
        }
    }
    0
}

fn is_ignored_raw_import_ext(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.is_empty() || low == "thumbs.db" || low == ".ds_store" || low.starts_with("tmp-") {
        return true;
    }
    let ext = Path::new(&low)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        ".tmp"
            | ".bak"
            | ".part"
            | ".crdownload"
            | ".exe"
            | ".dll"
            | ".cmd"
            | ".bat"
            | ".ps1"
            | ".zip"
            | ".7z"
            | ".rar"
            | ".lnk"
            | ".ini"
            | ".db"
            | ".md"
            | ".txt"
            | ".log"
            | ".crt"
            | ".key"
    )
}

fn is_two_hex_name(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn has_native_cache_buckets(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    let mut checked_files = 0usize;
    for ent in rd.flatten() {
        if !ent.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        if !is_two_hex_name(&name) {
            continue;
        }
        let Ok(sub_rd) = fs::read_dir(ent.path()) else {
            continue;
        };
        for f_ent in sub_rd.flatten() {
            if f_ent.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let fname = f_ent.file_name().to_string_lossy().into_owned();
            if is_internal_cache_file(&fname) {
                continue;
            }
            if let Some((meta, _, _, _, _, _)) = read_file_line_and_head(&f_ent.path()) {
                if !meta.url.is_empty() {
                    return true;
                }
            }
            checked_files += 1;
            if checked_files >= 8 {
                return false;
            }
        }
    }
    false
}

fn has_raw_cdn_subdirs(dir: &Path) -> bool {
    if let Some(base) = dir.file_name().and_then(|s| s.to_str()) {
        if is_asset_host(base) {
            return true;
        }
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for ent in rd.flatten() {
        if ent.file_type().is_ok_and(|t| t.is_dir()) {
            if let Some(name) = ent.file_name().to_str() {
                if is_asset_host(name) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn resolve_import_root(
    input: &str,
    active_cache_dir: &Path,
) -> Result<(PathBuf, bool, &'static str), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("请先选择或输入旧缓存目录路径".to_string());
    }
    let clean = clean_abs_path(Path::new(trimmed));
    if !clean.is_dir() {
        return Err(format!("目录不存在或无法访问：{}", trimmed));
    }
    if !active_cache_dir.as_os_str().is_empty() && is_same_or_nested_path(&clean, active_cache_dir) {
        return Err("不能导入当前正在使用的缓存目录（或其父目录/子目录）".to_string());
    }

    let sub_cache = clean.join("cache");
    if sub_cache.is_dir() {
        if !active_cache_dir.as_os_str().is_empty()
            && is_same_or_nested_path(&sub_cache, active_cache_dir)
        {
            return Err("不能导入当前正在使用的缓存目录".to_string());
        }
        if has_native_cache_buckets(&sub_cache) {
            return Ok((sub_cache, false, "GBF-Dock / 旧版原生缓存"));
        }
        if has_raw_cdn_subdirs(&sub_cache) {
            return Ok((sub_cache, true, "原始 CDN 目录结构（兼容查询串）"));
        }
    }

    if has_native_cache_buckets(&clean) {
        return Ok((clean, false, "GBF-Dock / 旧版原生缓存"));
    }
    if has_raw_cdn_subdirs(&clean) {
        return Ok((clean, true, "原始 CDN 目录结构（兼容查询串）"));
    }
    Ok((clean, false, "未识别到有效缓存"))
}

fn mime_type_for_path(url_path: &str) -> Option<&'static str> {
    let ext = Path::new(url_path)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    match ext.as_str() {
        ".png" => Some("image/png"),
        ".jpg" | ".jpeg" => Some("image/jpeg"),
        ".webp" => Some("image/webp"),
        ".gif" => Some("image/gif"),
        ".svg" => Some("image/svg+xml"),
        ".js" | ".mjs" | ".cjs" => Some("application/javascript"),
        ".css" => Some("text/css"),
        ".json" => Some("application/json"),
        ".mp3" => Some("audio/mpeg"),
        ".m4a" => Some("audio/mp4"),
        ".ogg" => Some("audio/ogg"),
        ".wav" => Some("audio/wav"),
        ".mp4" => Some("video/mp4"),
        ".webm" => Some("video/webm"),
        ".woff" => Some("font/woff"),
        ".woff2" => Some("font/woff2"),
        ".ttf" => Some("font/ttf"),
        ".otf" => Some("font/otf"),
        ".xml" => Some("application/xml"),
        ".txt" => Some("text/plain; charset=utf-8"),
        _ => None,
    }
}

fn inspect_import_file(root: &Path, file_path: &Path, is_raw_cdn: bool) -> Option<InspectedImport> {
    let md = fs::metadata(file_path).ok()?;
    if md.is_dir() {
        return None;
    }
    let fname = file_path.file_name()?.to_string_lossy();
    if is_internal_cache_file(&fname) {
        return None;
    }

    if !is_raw_cdn {
        let (meta, hdr_len, body_size, head, hn, mod_time) = read_file_line_and_head(file_path)?;
        let u = Url::parse(&meta.url).ok()?;
        let host = u.host_str().unwrap_or_default();
        if !is_asset_host(host) || body_size <= 0 {
            return None;
        }
        validate_asset_bytes(u.path(), &meta.header, &head[..hn], body_size <= hn as i64).ok()?;
        return Some(InspectedImport {
            src_path: file_path.to_path_buf(),
            url: meta.url,
            hdr: meta.header,
            loose_query: meta.loose_query,
            header_len: hdr_len as u64,
            body_size,
            mod_time,
        });
    }

    if is_ignored_raw_import_ext(&fname) || md.len() == 0 {
        return None;
    }
    let rel = file_path.strip_prefix(root).ok()?;
    let slash_rel = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");

    let root_base = root.file_name().and_then(|s| s.to_str()).unwrap_or_default();
    let (host, url_path) = if is_asset_host(root_base) {
        (
            root_base.to_ascii_lowercase(),
            format!("/{}", slash_rel.trim_start_matches('/')),
        )
    } else {
        let (h, rest) = slash_rel.split_once('/')?;
        if !is_asset_host(h) || rest.is_empty() {
            return None;
        }
        (
            h.to_ascii_lowercase(),
            format!("/{}", rest.trim_start_matches('/')),
        )
    };
    if url_path == "/" {
        return None;
    }

    let raw_url = format!("https://{}{}", host, url_path);
    let mut hdr = BTreeMap::new();
    if let Some(ct) = mime_type_for_path(&url_path) {
        hdr.insert("Content-Type".to_string(), vec![ct.to_string()]);
    }

    let mut f = File::open(file_path).ok()?;
    let mut head = [0u8; 512];
    let mut hn = 0usize;
    while hn < head.len() {
        match f.read(&mut head[hn..]) {
            Ok(0) => break,
            Ok(k) => hn += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let body_size = md.len() as i64;
    validate_asset_bytes(&url_path, &hdr, &head[..hn], body_size <= hn as i64).ok()?;
    Some(InspectedImport {
        src_path: file_path.to_path_buf(),
        url: raw_url,
        hdr,
        loose_query: true,
        header_len: 0,
        body_size,
        mod_time: md.modified().unwrap_or(UNIX_EPOCH),
    })
}

fn read_existing_cache_meta(store: &CacheStore, dst_path: &Path) -> Option<(String, SystemTime)> {
    {
        let rd = store.meta_idx.read().expect("meta_idx");
        if let Some(cm) = rd.get(dst_path) {
            if let Ok(md) = fs::metadata(dst_path) {
                if md.len() as i64 == cm.header_len + cm.body_size {
                    return Some((
                        cm.url.clone(),
                        md.modified().unwrap_or(UNIX_EPOCH),
                    ));
                }
            }
        }
    }
    let (meta, _, _, _, _, mod_time) = read_file_line_and_head(dst_path)?;
    Some((meta.url, mod_time))
}

fn should_replace_existing(
    strategy: &str,
    src_url: &str,
    src_mod: SystemTime,
    dst_path: &Path,
    store: &CacheStore,
) -> &'static str {
    let Some((dst_url, dst_mod)) = read_existing_cache_meta(store, dst_path) else {
        return "add";
    };
    match normalize_import_strategy(strategy) {
        "skip" => "skip",
        "overwrite" => "update",
        _ => {
            let src_ver = extract_version_timestamp(src_url);
            let dst_ver = extract_version_timestamp(&dst_url);
            if src_ver > 0 && dst_ver > 0 && src_ver != dst_ver {
                return if src_ver > dst_ver { "update" } else { "skip" };
            }
            if src_ver > 0 && dst_ver == 0 {
                return "update";
            }
            if normalize_cdn_shard_url(src_url) != normalize_cdn_shard_url(&dst_url)
                && src_mod > dst_mod
            {
                return "update";
            }
            "skip"
        }
    }
}

pub fn preview_import_cache(
    store: &CacheStore,
    input_path: &str,
    strategy: &str,
) -> Result<ImportPreview, String> {
    let strat = normalize_import_strategy(strategy);
    let active_root = store.get_cache_root();
    let (resolved, is_raw_cdn, format) = resolve_import_root(input_path, &active_root)?;
    let mut rep = ImportPreview {
        path: input_path.to_string(),
        resolved_path: resolved.to_string_lossy().into_owned(),
        format: format.to_string(),
        ..Default::default()
    };
    if format == "未识别到有效缓存" {
        return Ok(rep);
    }

    let mut stack = vec![resolved.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let fp = ent.path();
            if ent.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(fp);
                continue;
            }
            let name = ent.file_name().to_string_lossy().into_owned();
            if is_internal_cache_file(&name) {
                continue;
            }
            if is_raw_cdn && is_ignored_raw_import_ext(&name) {
                continue;
            }
            let Some(item) = inspect_import_file(&resolved, &fp, is_raw_cdn) else {
                rep.invalid_files += 1;
                continue;
            };
            rep.valid_files += 1;
            rep.valid_bytes += item.body_size;
            let dst = cache_path(&active_root, &item.url);
            match should_replace_existing(strat, &item.url, item.mod_time, &dst, store) {
                "add" => {
                    rep.new_files += 1;
                    rep.will_copy_bytes += item.body_size;
                }
                "update" => {
                    rep.updatable_files += 1;
                    rep.will_copy_bytes += item.body_size;
                }
                _ => rep.skipped_files += 1,
            }
        }
    }
    Ok(rep)
}

fn clean_import_headers(src: &BTreeMap<String, Vec<String>>) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, vv) in src {
        if is_hop_header(k)
            || k.eq_ignore_ascii_case("set-cookie")
            || k.eq_ignore_ascii_case("date")
            || k.eq_ignore_ascii_case("age")
        {
            continue;
        }
        let cname = canonical_header_name(k);
        out.entry(cname).or_default().extend(vv.iter().cloned());
    }
    out
}

fn copy_cache_entry_atomic(
    store: &CacheStore,
    dst: &Path,
    item: &InspectedImport,
) -> Result<i64, String> {
    let mut src_file = File::open(&item.src_path).map_err(|e| e.to_string())?;
    if item.header_len > 0 {
        src_file
            .seek(SeekFrom::Start(item.header_len))
            .map_err(|e| e.to_string())?;
    }

    let hdr = clean_import_headers(&item.hdr);
    let meta_bytes = serde_json::to_vec(&EntryMeta {
        url: item.url.clone(),
        header: hdr.clone(),
        loose_query: item.loose_query,
    })
    .map_err(|e| e.to_string())?;
    let header_len = (meta_bytes.len() + 1) as i64;

    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let seq = store.meta_idx_writes.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!("tmp-imp-{}-{}", std::process::id(), seq));

    let write_res: Result<(), String> = (|| {
        let mut f = File::create(&tmp_path).map_err(|e| e.to_string())?;
        f.write_all(&meta_bytes).map_err(|e| e.to_string())?;
        f.write_all(b"\n").map_err(|e| e.to_string())?;
        let copied = io::copy(
            &mut io::Read::by_ref(&mut src_file).take(item.body_size as u64),
            &mut f,
        )
            .map_err(|e| e.to_string())?;
        if copied as i64 != item.body_size {
            return Err("unexpected EOF during cache import".to_string());
        }
        f.flush().map_err(|e| e.to_string())?;
        let _ = f.set_modified(item.mod_time);
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    let _usage = store.usage_mu.lock().expect("usage_mu");
    let old_md = fs::metadata(dst).ok();
    let existed = old_md.is_some();
    let old_size = old_md.map(|m| m.len() as i64).unwrap_or(0);

    if let Err(e) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(dst);
        if let Err(e2) = fs::rename(&tmp_path, dst) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("导入改名失败：{} / {}", e, e2));
        }
    }

    let mut written_bytes = 0i64;
    if let Ok(st) = fs::metadata(dst) {
        written_bytes = st.len() as i64;
        store
            .cached_bytes
            .fetch_add(written_bytes - old_size, Ordering::Relaxed);
        if !existed {
            store.cached_files.fetch_add(1, Ordering::Relaxed);
        }
        store.meta_idx.write().expect("meta_idx").insert(
            dst.to_path_buf(),
            CachedMeta {
                url: item.url.clone(),
                header: hdr,
                header_len,
                body_size: item.body_size,
                mod_time: item.mod_time,
                last_access: item.mod_time,
                loose_query: item.loose_query,
            },
        );
        store.ram.delete(&dst.to_string_lossy());
        store.meta_idx_dirty.store(true, Ordering::Relaxed);
    }
    Ok(written_bytes)
}

pub fn merge_cache_from<F>(
    store: &Arc<CacheStore>,
    cancel_flag: &AtomicBool,
    input_path: &str,
    strategy: &str,
    mut on_progress: Option<F>,
) -> Result<ImportResult, String>
where
    F: FnMut(&ImportProgress),
{
    let strat = normalize_import_strategy(strategy);
    let active_root = store.get_cache_root();
    let (resolved, is_raw_cdn, format) = resolve_import_root(input_path, &active_root)?;
    let mut res = ImportResult {
        resolved_path: resolved.to_string_lossy().into_owned(),
        format: format.to_string(),
        ..Default::default()
    };
    if format == "未识别到有效缓存" {
        res.message = "未在该目录检测到有效的 GBF 静态资源缓存。".to_string();
        return Ok(res);
    }

    let mut prog = ImportProgress {
        running: true,
        stage: "正在扫描待并入文件…".to_string(),
        ..Default::default()
    };
    if let Some(ref mut cb) = on_progress {
        cb(&prog);
    }

    struct QueuedItem {
        dst: PathBuf,
        action: &'static str,
        item: InspectedImport,
    }

    let mut queue = Vec::new();
    let mut stack = vec![resolved.clone()];
    let mut cancelled_during_walk = false;

    while let Some(dir) = stack.pop() {
        if cancel_flag.load(Ordering::Relaxed) {
            cancelled_during_walk = true;
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if cancel_flag.load(Ordering::Relaxed) {
                cancelled_during_walk = true;
                break;
            }
            let fp = ent.path();
            if ent.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(fp);
                continue;
            }
            let name = ent.file_name().to_string_lossy().into_owned();
            if is_internal_cache_file(&name) {
                continue;
            }
            if is_raw_cdn && is_ignored_raw_import_ext(&name) {
                continue;
            }
            let Some(item) = inspect_import_file(&resolved, &fp, is_raw_cdn) else {
                res.invalid += 1;
                prog.invalid = res.invalid;
                continue;
            };
            let dst = cache_path(&active_root, &item.url);
            let act = should_replace_existing(strat, &item.url, item.mod_time, &dst, store);
            if act == "skip" {
                res.skipped += 1;
                prog.skipped = res.skipped;
                continue;
            }
            prog.total_copy_bytes += item.body_size;
            queue.push(QueuedItem { dst, action: act, item });
        }
    }

    if cancelled_during_walk {
        res.cancelled = true;
        res.message = "已取消扫描，未修改当前缓存。".to_string();
        return Ok(res);
    }

    prog.total = queue.len() as i64;
    prog.stage = "正在写入并合并缓存…".to_string();
    if let Some(ref mut cb) = on_progress {
        cb(&prog);
    }

    let total_q = queue.len();
    for (i, q) in queue.into_iter().enumerate() {
        if cancel_flag.load(Ordering::Relaxed) {
            res.cancelled = true;
            break;
        }
        if copy_cache_entry_atomic(store, &q.dst, &q.item).is_ok() {
            if q.action == "add" {
                res.added += 1;
                prog.added = res.added;
            } else {
                res.updated += 1;
                prog.updated = res.updated;
            }
            res.copied_bytes += q.item.body_size;
            prog.copied_bytes = res.copied_bytes;
        } else {
            res.invalid += 1;
            prog.invalid = res.invalid;
        }
        prog.processed = (i + 1) as i64;
        if let Some(ref mut cb) = on_progress {
            if i % 8 == 0 || i + 1 == total_q {
                cb(&prog);
            }
        }
    }

    store.scan_cache_usage();
    if res.added + res.updated > 0 {
        let store_bg = Arc::clone(store);
        std::thread::spawn(move || {
            let _ = store_bg.save_meta_index();
        });
    }
    res.message = if res.cancelled {
        format!(
            "已取消并入（已安全保留本次已完成的 {} 个新增、{} 个更新文件）。",
            res.added, res.updated
        )
    } else {
        format!(
            "缓存并入完成：新增 {} 个，更新 {} 个，跳过 {} 个，过滤坏档 {} 个（写入 {:.1} MB）。",
            res.added,
            res.updated,
            res.skipped,
            res.invalid,
            res.copied_bytes as f64 / (1024.0 * 1024.0)
        )
    };
    Ok(res)
}

fn user_common_folders() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = user_home_dir() {
        for sub in ["Desktop", "Downloads", "Documents"] {
            dirs.push(home.join(sub));
        }
    }
    dirs
}

pub fn detect_old_cache_dirs(store: &CacheStore, app_dir: &Path) -> Vec<ImportPreview> {
    let mut search_roots = Vec::new();
    if !app_dir.as_os_str().is_empty() {
        let clean_app = clean_abs_path(app_dir);
        if let Some(parent) = clean_app.parent() {
            search_roots.push(parent.to_path_buf());
        }
    }
    search_roots.extend(user_common_folders());

    let mut cand_paths = Vec::new();
    let mut seen_root = HashSet::new();
    let mut dirs_visited = 0usize;
    const MAX_DIRS: usize = 180;

    for root in search_roots {
        if !root.is_dir() {
            continue;
        }
        let rk = canonical_path_key(&root);
        if !seen_root.insert(rk) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&root) else {
            continue;
        };
        for ent in rd.flatten() {
            if dirs_visited >= MAX_DIRS {
                break;
            }
            if !ent.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            dirs_visited += 1;
            let name = ent.file_name().to_string_lossy().into_owned();
            let low_name = name.to_ascii_lowercase();
            let sub = ent.path();
            if low_name.contains("gbf")
                || low_name.contains("granblue")
                || low_name.contains("dock")
                || low_name == "cache"
                || is_asset_host(&name)
            {
                cand_paths.push(sub);
                continue;
            }
            let Ok(sub_rd) = fs::read_dir(&sub) else {
                continue;
            };
            for se in sub_rd.flatten() {
                if dirs_visited >= MAX_DIRS {
                    break;
                }
                if !se.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                dirs_visited += 1;
                let sname = se.file_name().to_string_lossy().into_owned();
                let sl = sname.to_ascii_lowercase();
                if sl == "cache" || sl.contains("gbf") || is_asset_host(&sname) {
                    cand_paths.push(sub.clone());
                    break;
                }
            }
        }
    }

    let mut seen_resolved = HashSet::new();
    let mut out = Vec::new();
    for cp in cand_paths {
        let Ok(prev) = preview_import_cache(store, &cp.to_string_lossy(), "newer") else {
            continue;
        };
        if prev.valid_files <= 0 {
            continue;
        }
        let rk = canonical_path_key(Path::new(&prev.resolved_path));
        if !seen_resolved.insert(rk) {
            continue;
        }
        out.push(prev);
        if out.len() >= 12 {
            break;
        }
    }

    out.sort_by(|a, b| {
        b.valid_files
            .cmp(&a.valid_files)
            .then_with(|| b.valid_bytes.cmp(&a.valid_bytes))
    });
    out
}

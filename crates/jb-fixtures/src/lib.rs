use anyhow::{Context, Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureManifest {
    pub name: String,
    pub windows: Vec<ManifestWindow>,
    pub fixtures: Vec<ManifestFixture>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestWindow {
    pub name: String,
    pub start_height: u32,
    pub end_height: u32,
    pub representative_heights: Vec<u32>,
    #[serde(default)]
    pub epoch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFixture {
    pub id: String,
    pub description: String,
    pub window: String,
    #[serde(default)]
    pub tx_hex: Option<String>,
    #[serde(default)]
    pub tx_hex_blob: Option<String>,
    #[serde(default)]
    pub tx_hex_field: Option<String>,
    #[serde(default)]
    pub txid: Option<String>,
    #[serde(default = "default_spend_type")]
    pub spend_type: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct MaterializedFixture {
    pub id: String,
    pub description: String,
    pub window: String,
    pub epoch: Option<String>,
    pub height: u32,
    pub tx_hex: String,
    pub spend_type: String,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct FixtureOptions {
    pub rpc_fetch: bool,
    pub cache_dir: PathBuf,
    pub limit_per_epoch: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchItemReport {
    pub txid: String,
    pub status: String,
    #[serde(default)]
    pub cache_path: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchReport {
    pub manifest_name: String,
    pub cache_dir: String,
    pub total_txids: usize,
    pub fetched: usize,
    pub cached: usize,
    pub failed: usize,
    pub items: Vec<FetchItemReport>,
}

impl Default for FixtureOptions {
    fn default() -> Self {
        Self {
            rpc_fetch: false,
            cache_dir: default_cache_dir(),
            limit_per_epoch: 200,
        }
    }
}

fn default_spend_type() -> String {
    "p2wpkh".to_string()
}

pub fn default_cache_dir() -> PathBuf {
    if let Ok(path) = std::env::var("JB_FIXTURE_CACHE") {
        return PathBuf::from(path);
    }
    PathBuf::from("fixtures").join("cache")
}

pub fn load_manifest(path: &Path) -> Result<FixtureManifest> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))
}

pub fn materialize_fixtures(
    manifest_path: &Path,
    manifest: &FixtureManifest,
    opts: &FixtureOptions,
) -> Result<Vec<MaterializedFixture>> {
    let manifest_dir = manifest_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&opts.cache_dir)
        .with_context(|| format!("creating {}", opts.cache_dir.display()))?;

    let rpc = if opts.rpc_fetch {
        Some(SimpleRpc::from_env()?)
    } else {
        None
    };

    let mut windows = BTreeMap::new();
    for w in &manifest.windows {
        if w.start_height > w.end_height {
            return Err(anyhow!(
                "manifest window {} has start_height > end_height",
                w.name
            ));
        }
        windows.insert(w.name.clone(), w.clone());
    }

    let mut grouped: BTreeMap<String, Vec<&ManifestFixture>> = BTreeMap::new();
    for fixture in &manifest.fixtures {
        grouped
            .entry(fixture.window.clone())
            .or_default()
            .push(fixture);
    }

    let mut out = Vec::new();
    for (window_name, fixtures) in grouped {
        let window = windows
            .get(&window_name)
            .ok_or_else(|| anyhow!("fixture window {} not found in windows list", window_name))?;

        let mut produced = 0usize;
        for height in &window.representative_heights {
            if *height < window.start_height || *height > window.end_height {
                return Err(anyhow!(
                    "window {} representative height {} is outside [{}, {}]",
                    window.name,
                    height,
                    window.start_height,
                    window.end_height
                ));
            }
            for fixture in &fixtures {
                if produced >= opts.limit_per_epoch {
                    break;
                }
                let tx_hex = resolve_tx_hex(fixture, &manifest_dir, &opts.cache_dir, rpc.as_ref())?;
                out.push(MaterializedFixture {
                    id: fixture.id.clone(),
                    description: fixture.description.clone(),
                    window: window.name.clone(),
                    epoch: window.epoch.clone(),
                    height: *height,
                    tx_hex,
                    spend_type: fixture.spend_type.clone(),
                    metadata: fixture.metadata.clone(),
                });
                produced += 1;
            }
            if produced >= opts.limit_per_epoch {
                break;
            }
        }
    }

    Ok(out)
}

pub fn fetch_txid_fixtures(manifest: &FixtureManifest, cache_dir: &Path) -> Result<FetchReport> {
    fs::create_dir_all(cache_dir).with_context(|| format!("creating {}", cache_dir.display()))?;
    let mut txids = manifest
        .fixtures
        .iter()
        .filter_map(|f| f.txid.clone())
        .collect::<Vec<_>>();
    txids.sort();
    txids.dedup();

    if txids.is_empty() {
        return Ok(FetchReport {
            manifest_name: manifest.name.clone(),
            cache_dir: cache_dir.display().to_string(),
            total_txids: 0,
            fetched: 0,
            cached: 0,
            failed: 0,
            items: Vec::new(),
        });
    }

    let rpc = SimpleRpc::from_env()?;

    let mut items = Vec::new();
    let mut fetched = 0usize;
    let mut cached = 0usize;
    let mut failed = 0usize;

    for txid in txids {
        let cache_path = match cache_file_path(cache_dir, &txid) {
            Ok(p) => p,
            Err(e) => {
                failed += 1;
                items.push(FetchItemReport {
                    txid,
                    status: "failed".to_string(),
                    cache_path: None,
                    error: Some(format!("{e:#}")),
                });
                continue;
            }
        };
        if read_cached_tx_hex(cache_dir, &txid)?.is_some() {
            cached += 1;
            items.push(FetchItemReport {
                txid,
                status: "cached".to_string(),
                cache_path: Some(cache_path.display().to_string()),
                error: None,
            });
            continue;
        }

        match fetch_tx_hex_by_txid(&rpc, &txid) {
            Ok(tx_hex) => {
                write_cached_tx_hex(cache_dir, &txid, &tx_hex)?;
                fetched += 1;
                items.push(FetchItemReport {
                    txid,
                    status: "fetched".to_string(),
                    cache_path: Some(cache_path.display().to_string()),
                    error: None,
                });
            }
            Err(e) => {
                failed += 1;
                items.push(FetchItemReport {
                    txid,
                    status: "failed".to_string(),
                    cache_path: None,
                    error: Some(format!("{e:#}")),
                });
            }
        }
    }

    Ok(FetchReport {
        manifest_name: manifest.name.clone(),
        cache_dir: cache_dir.display().to_string(),
        total_txids: items.len(),
        fetched,
        cached,
        failed,
        items,
    })
}

fn resolve_tx_hex(
    fixture: &ManifestFixture,
    manifest_dir: &Path,
    cache_dir: &Path,
    rpc: Option<&SimpleRpc>,
) -> Result<String> {
    if let Some(tx_hex) = &fixture.tx_hex {
        return Ok(tx_hex.clone());
    }
    if let Some(blob_path) = &fixture.tx_hex_blob {
        let resolved = resolve_blob_path(manifest_dir, blob_path)?;
        return read_blob_tx_hex(&resolved, fixture.tx_hex_field.as_deref());
    }
    if let Some(txid) = &fixture.txid {
        if let Some(cached) = read_cached_tx_hex(cache_dir, txid)? {
            return Ok(cached);
        }
        if let Some(rpc) = rpc {
            let fetched = fetch_tx_hex_by_txid(rpc, txid)?;
            write_cached_tx_hex(cache_dir, txid, &fetched)?;
            return Ok(fetched);
        }
        return Err(anyhow!(
            "fixture {} needs txid {} but rpc_fetch=false and cache miss",
            fixture.id,
            txid
        ));
    }
    Err(anyhow!(
        "fixture {} missing tx source: set tx_hex, tx_hex_blob, or txid",
        fixture.id
    ))
}

#[derive(Deserialize)]
struct BlobFile {
    tx_hex: String,
}

fn read_blob_tx_hex(path: &Path, field: Option<&str>) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("reading blob {}", path.display()))?;
    if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
        if let Some(field) = field {
            if let Some(s) = v.get(field).and_then(|x| x.as_str()) {
                return Ok(s.to_string());
            }
            return Err(anyhow!(
                "blob {} missing requested tx_hex_field {}",
                path.display(),
                field
            ));
        }
        if let Ok(v2) = serde_json::from_value::<BlobFile>(v.clone()) {
            return Ok(v2.tx_hex);
        }
        if let Some(s) = v.as_str() {
            return Ok(s.to_string());
        }
    }
    Err(anyhow!("unsupported blob format: {}", path.display()))
}

#[derive(Serialize, Deserialize)]
struct CacheFile {
    txid: String,
    tx_hex: String,
}

fn validate_txid(txid: &str) -> Result<()> {
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(anyhow!("invalid txid {txid:?}: expected 64 hex characters"));
    }
    Ok(())
}

fn allowed_manifest_root(manifest_dir: &Path) -> PathBuf {
    if manifest_dir.file_name().and_then(|s| s.to_str()) == Some("manifests") {
        if let Some(parent) = manifest_dir.parent() {
            if parent.file_name().and_then(|s| s.to_str()) == Some("fixtures") {
                if let Some(repo_root) = parent.parent() {
                    if !repo_root.as_os_str().is_empty() {
                        return repo_root.to_path_buf();
                    }
                    return PathBuf::from(".");
                }
            }
            return parent.to_path_buf();
        }
    }
    manifest_dir.to_path_buf()
}

fn resolve_blob_path(manifest_dir: &Path, blob_ref: &str) -> Result<PathBuf> {
    if blob_ref.is_empty() || blob_ref.contains('\0') {
        return Err(anyhow!("invalid tx_hex_blob path"));
    }
    let rel = Path::new(blob_ref);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
    {
        return Err(anyhow!("tx_hex_blob must be a relative path: {blob_ref:?}"));
    }
    let allowed_root = fs::canonicalize(allowed_manifest_root(manifest_dir))
        .with_context(|| format!("canonicalizing manifest root for {}", manifest_dir.display()))?;
    let joined = manifest_dir.join(rel);
    let canonical = fs::canonicalize(&joined)
        .with_context(|| format!("canonicalizing blob {}", joined.display()))?;
    if !canonical.starts_with(&allowed_root) {
        return Err(anyhow!(
            "tx_hex_blob escapes allowed workspace root: {blob_ref:?}"
        ));
    }
    Ok(canonical)
}

fn read_cached_tx_hex(cache_dir: &Path, txid: &str) -> Result<Option<String>> {
    let path = cache_file_path(cache_dir, txid)?;
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let cached: CacheFile =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(cached.tx_hex))
}

fn write_cached_tx_hex(cache_dir: &Path, txid: &str, tx_hex: &str) -> Result<()> {
    fs::create_dir_all(cache_dir).with_context(|| format!("creating {}", cache_dir.display()))?;
    let path = cache_file_path(cache_dir, txid)?;
    let payload = CacheFile {
        txid: txid.to_string(),
        tx_hex: tx_hex.to_string(),
    };
    fs::write(&path, serde_json::to_vec_pretty(&payload)?)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn cache_file_path(cache_dir: &Path, txid: &str) -> Result<PathBuf> {
    validate_txid(txid)?;
    Ok(cache_dir.join(format!("{}.json", txid)))
}

fn fetch_tx_hex_by_txid(rpc: &SimpleRpc, txid: &str) -> Result<String> {
    let v = rpc.call("getrawtransaction", json!([txid, false]))?;
    v.as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("getrawtransaction returned non-string for txid {}", txid))
}

#[derive(Clone)]
struct SimpleRpc {
    url: String,
    user: String,
    pass: String,
}

#[derive(Debug, Deserialize)]
struct SimpleRpcResponse {
    result: Option<Value>,
    error: Option<SimpleRpcErr>,
}

#[derive(Debug, Deserialize)]
struct SimpleRpcErr {
    code: i64,
    message: String,
}

impl SimpleRpc {
    fn from_env() -> Result<Self> {
        Ok(Self {
            url: std::env::var("BITCOIND_RPC_URL")
                .context("missing BITCOIND_RPC_URL (example: http://127.0.0.1:8332)")?,
            user: std::env::var("BITCOIND_RPC_USER").context("missing BITCOIND_RPC_USER")?,
            pass: std::env::var("BITCOIND_RPC_PASS").context("missing BITCOIND_RPC_PASS")?,
        })
    }

    fn call(&self, method: &str, params: Value) -> Result<Value> {
        let req = json!({
            "jsonrpc":"1.0",
            "id":"jb",
            "method": method,
            "params": params
        });
        let auth = format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", self.user, self.pass))
        );
        let resp: SimpleRpcResponse = ureq::post(&self.url)
            .set("content-type", "text/plain")
            .set("authorization", &auth)
            .send_json(req)
            .with_context(|| format!("rpc call failed: {method}"))?
            .into_json()
            .with_context(|| format!("rpc decode failed: {method}"))?;
        if let Some(err) = resp.error {
            return Err(anyhow!("rpc {method} error {}: {}", err.code, err.message));
        }
        resp.result
            .ok_or_else(|| anyhow!("rpc {method} returned null result"))
    }
}

#[cfg(test)]
mod tests {
    use super::{cache_file_path, resolve_blob_path};
    use std::fs;

    #[test]
    fn cache_file_path_rejects_non_hex_or_traversal_txid() {
        let dir = std::env::temp_dir();
        assert!(cache_file_path(&dir, "../escape").is_err());
        assert!(cache_file_path(&dir, "abcd").is_err());
        assert!(cache_file_path(&dir, &format!("{}g", "a".repeat(63))).is_err());
        let ok = cache_file_path(&dir, &"a".repeat(64)).expect("valid 64-hex txid");
        assert!(ok.ends_with(format!("{}.json", "a".repeat(64))));
    }

    #[test]
    fn resolve_blob_path_rejects_absolute_and_escaping_paths() {
        let root = std::env::temp_dir().join(format!("jb-fix-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let nested = root.join("sub");
        fs::create_dir_all(&nested).unwrap();
        let outside = root.join("outside.json");
        let inside = nested.join("inside.json");
        fs::write(&outside, br#"{"tx_hex":"00"}"#).unwrap();
        fs::write(&inside, br#"{"tx_hex":"00"}"#).unwrap();

        assert!(resolve_blob_path(&nested, "inside.json").is_ok());
        assert!(resolve_blob_path(&nested, "../outside.json").is_err());
        assert!(resolve_blob_path(&nested, outside.to_str().unwrap()).is_err());

        // Under fixtures/manifests, ../blobs and ../../corpus stay within workspace root.
        let ws = root.join("ws");
        let manifests = ws.join("fixtures").join("manifests");
        let blobs = ws.join("fixtures").join("blobs");
        fs::create_dir_all(&manifests).unwrap();
        fs::create_dir_all(&blobs).unwrap();
        fs::write(blobs.join("ok.json"), br#"{"tx_hex":"00"}"#).unwrap();
        assert!(resolve_blob_path(&manifests, "../blobs/ok.json").is_ok());
        assert!(resolve_blob_path(&manifests, "../../../outside.json").is_err());

        let _ = fs::remove_dir_all(&root);
    }
}

//! Fetching subscription feeds with an on-disk conditional cache.
//!
//! Public feeds are large (hundreds of kilobytes of text), change a few times
//! a day, and are fetched over metered, filtered mobile links. Three things
//! keep that cheap and robust:
//!
//! * **gzip.** Share links compress five- to tenfold; `raw.githubusercontent.com`
//!   serves gzip when offered it.
//! * **Validators.** The previous response's `ETag` and `Last-Modified` are
//!   replayed, so an unchanged feed costs one `304` round trip.
//! * **A fallback.** When the network fails — the common case on a censored
//!   link, and the reason discovery is being run at all — the last good body
//!   is used rather than nothing.
//!
//! Each source `id` owns files in the cache directory: `<id>.txt` (the decoded
//! body) and `<id>.meta` (JSON validators plus the URL they belong to). A
//! signed source also keeps `<id>.sig` (JSON: the serving URL and the Ed25519
//! signature that was accepted for the body). All are replaced atomically,
//! write-then-rename, so a process killed mid-write never leaves a torn body
//! that parses as half a feed.
//!
//! The signature sidecar is what makes a cached body safe to serve without the
//! network. A `304` or a fallback reuses the cached bytes, so those bytes are
//! re-checked against the stored signature first: a body tampered with on disk
//! (or left by an older, unsigned cache) does not verify, and the cache is
//! refused rather than served. A build with no key, or a source with no
//! signature, keeps the plain cache behaviour.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zero_net::{FetchLimits, FetchOptions, Fetched, Validators};

/// Upper bound on a decoded feed body.
pub const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;

/// One subscription source.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct FeedSource {
    pub id: String,
    pub url: String,
    #[serde(default = "default_tier")]
    pub tier: u32,
    /// A detached-signature URL (`<url>.sig`, an `ed25519:<hex>` line). When
    /// set and a signing key is compiled in ([`crate::sign`]), a freshly
    /// downloaded body is verified against it and dropped if it does not
    /// verify: the tested list the app trusts first cannot be swapped by a
    /// CDN or a network in the middle. Feeds without a signature are
    /// unaffected, and so is a build with no key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_url: Option<String>,
    /// Other URLs that serve the same body, tried in order when the primary
    /// fails. GitHub raw, jsDelivr and Fastly are blocked at different times
    /// in Iran, so a feed carries more than one where it can.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<String>,
}

fn default_tier() -> u32 {
    1
}

/// How a feed body was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedStatus {
    /// Downloaded fresh.
    Ok,
    /// The network failed; the cached body was used.
    Cached,
    /// The origin confirmed the cached body is current.
    NotModified,
    /// Nothing usable: the network failed and there is no cache.
    Error,
}

impl FeedStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            FeedStatus::Ok => "ok",
            FeedStatus::Cached => "cached",
            FeedStatus::NotModified => "not_modified",
            FeedStatus::Error => "error",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FeedResult {
    pub status: FeedStatus,
    /// The body to parse; `None` only with [`FeedStatus::Error`].
    pub body: Option<String>,
    /// Decoded size of the body.
    pub bytes: usize,
    /// Why the network fetch failed, when it did (also set for `Cached`).
    pub error: Option<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct Meta {
    url: String,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    last_modified: Option<String>,
}

/// The signature sidecar stored beside a cached body for a signed source. It
/// records the serving URL the signature belongs to and the accepted Ed25519
/// signature as hex (`128` chars, no `ed25519:` prefix). Keeping the URL here
/// ties the signature to the body fetched from that address, the same way
/// [`Meta`] ties validators to theirs, so a signature is never reused for a
/// body that came from somewhere else.
#[derive(Debug, Default, Deserialize, Serialize)]
struct SigMeta {
    url: String,
    #[serde(default)]
    sig: String,
}

/// A file name derived from a source id that cannot escape the cache
/// directory: ids come from a remote-updatable source list, so `../x` must not
/// become a path.
fn cache_stem(id: &str) -> String {
    let clean = !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if clean {
        id.to_string()
    } else {
        format!("feed-{}", &blake3::hash(id.as_bytes()).to_hex()[..16])
    }
}

fn paths(cache_dir: &Path, id: &str) -> (PathBuf, PathBuf) {
    let stem = cache_stem(id);
    (
        cache_dir.join(format!("{stem}.txt")),
        cache_dir.join(format!("{stem}.meta")),
    )
}

/// Path of the signature sidecar for `id`, beside its `.txt`/`.meta`.
fn sig_path(cache_dir: &Path, id: &str) -> PathBuf {
    cache_dir.join(format!("{}.sig", cache_stem(id)))
}

/// Parse the 64-byte Ed25519 signature out of an `ed25519:<hex>` line. Only
/// called on a line [`crate::sign::verify`] already accepted, so the shape is
/// known good; `None` is a defensive fallback, never expected in practice.
fn signature_bytes(line: &str) -> Option<[u8; 64]> {
    let hex = line.trim().strip_prefix("ed25519:")?;
    if hex.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    hex::decode_to_slice(hex, &mut out).ok()?;
    Some(out)
}

/// The stored detached signature for a cached body as an `ed25519:<hex>` line,
/// but only when the sidecar exists, is well formed, and belongs to
/// `expected_url`. `None` means "no usable signature on disk", which a signed
/// source treats as a reason to refuse the cache, not to trust it.
fn cached_signature_line(cache_dir: Option<&Path>, id: &str, expected_url: &str) -> Option<String> {
    let bytes = std::fs::read(sig_path(cache_dir?, id)).ok()?;
    let meta: SigMeta = serde_json::from_slice(&bytes).ok()?;
    if meta.sig.is_empty() || meta.url != expected_url {
        return None;
    }
    Some(format!("ed25519:{}", meta.sig))
}

fn write_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, contents)?;
    std::fs::rename(&temporary, path)
}

/// Fetch a detached signature (`<url>.sig`, an `ed25519:<hex>` line) and
/// check it over `body` against the compiled-in key. A short body, fetched
/// with no cache and no gzip.
///
/// Returns `Ok(Some(bytes))` with the 64 signature bytes that verified (the
/// caller persists them so the cached body can be re-checked offline),
/// `Ok(None)` when a signature was fetched but none matched, and `Err` when no
/// signature could be fetched at all — so a caller never mistakes "could not
/// check" for "passed". Signature URLs are tried in order and a failed one is
/// skipped, so one dead host does not sink a body another host can vouch for.
async fn verify_body(
    sig_urls: &[String],
    body: &[u8],
    timeout: Duration,
) -> Result<Option<[u8; 64]>, String> {
    let limits = FetchLimits {
        max_bytes: 4096,
        timeout,
        max_redirects: 5,
    };
    let mut fetched_any = false;
    let mut last_error = String::from("no signature address");
    for sig_url in sig_urls {
        match zero_net::fetch_with(
            sig_url,
            &limits,
            &Validators::default(),
            &FetchOptions::default(),
        )
        .await
        {
            Ok(Fetched::Body { body: sig, .. }) => {
                fetched_any = true;
                let line = String::from_utf8_lossy(&sig);
                // One signature that verifies is enough: the key is what
                // makes it trustworthy, not the host that served it.
                if crate::sign::verify(body, &line) {
                    // `verify` already parsed the line, so the bytes are there.
                    if let Some(bytes) = signature_bytes(&line) {
                        return Ok(Some(bytes));
                    }
                    last_error = format!("{sig_url}: verified signature could not be parsed");
                } else {
                    last_error = format!("{sig_url}: the signature does not match");
                }
            }
            Ok(Fetched::NotModified) => last_error = "unexpected 304 without validators".into(),
            Err(error) => last_error = format!("{sig_url}: {error}"),
        }
    }
    if fetched_any {
        Ok(None)
    } else {
        Err(last_error)
    }
}

/// Where to look for the signature of a body fetched from `url`.
///
/// The usual feed keeps its signature beside it (`<url>.sig`) on every host
/// that serves it. The host that served the body is asked first: it is the
/// one that is reachable. The others follow, so a primary that is down or
/// filtered (the common reason a mirror was used at all) does not leave a
/// good body unverifiable. A signature at an address that does not follow
/// that pattern is used as given.
fn signature_urls(source: &FeedSource, url: &str) -> Vec<String> {
    let Some(sig_url) = source.sig_url.as_deref() else {
        return Vec::new();
    };
    if sig_url != format!("{}.sig", source.url) {
        return vec![sig_url.to_string()];
    }
    let mut urls: Vec<String> = Vec::new();
    for candidate in std::iter::once(url)
        .chain(std::iter::once(source.url.as_str()))
        .chain(source.mirrors.iter().map(String::as_str))
    {
        let sig = format!("{candidate}.sig");
        if !urls.contains(&sig) {
            urls.push(sig);
        }
    }
    urls
}

/// Fetch one feed, consulting and updating the cache in `cache_dir` (if any).
///
/// The primary URL is tried first, then each mirror: a host that is filtered
/// today but not tomorrow (or the reverse) does not decide whether discovery
/// has anything to read. Validators are replayed only for the URL that issued
/// them, so a mirror is never told "not modified" about another host's file.
pub async fn fetch_feed(
    source: &FeedSource,
    cache_dir: Option<&Path>,
    timeout: Duration,
) -> FeedResult {
    let files = cache_dir.map(|dir| paths(dir, &source.id));
    // Keep the raw bytes, not just the lossy string: a cached body is
    // re-verified against its stored signature, and that check must see the
    // exact bytes on disk.
    let cached_bytes: Option<Vec<u8>> = files
        .as_ref()
        .and_then(|(body, _)| std::fs::read(body).ok());
    let cached_body: Option<String> = cached_bytes
        .as_ref()
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    let stored = files.as_ref().and_then(|(_, meta)| {
        std::fs::read(meta)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Meta>(&bytes).ok())
    });
    // A signed source with a key compiled in must re-check any cached body it
    // serves without the network (a 304 or a fallback) against the signature
    // stored beside it. Without a key or a signature the plain cache stands.
    let verify_cache = source.sig_url.is_some() && crate::sign::key_configured();

    let mut last_error: Option<String> = None;
    for url in std::iter::once(source.url.as_str()).chain(source.mirrors.iter().map(String::as_str))
    {
        // Validators are only replayed for the URL they were issued by: a
        // source that moved must not be told "not modified" about a
        // different file.
        let validators = match (cached_body.as_ref(), stored.as_ref()) {
            (Some(_), Some(meta)) if meta.url == url => Validators {
                etag: meta.etag.clone(),
                last_modified: meta.last_modified.clone(),
            },
            _ => Validators::default(),
        };
        let limits = FetchLimits {
            max_bytes: MAX_FEED_BYTES,
            timeout,
            max_redirects: 5,
        };
        let fetched = zero_net::fetch_with(
            url,
            &limits,
            &validators,
            &FetchOptions { accept_gzip: true },
        )
        .await;

        match fetched {
            Ok(Fetched::NotModified) => match &cached_body {
                Some(body) => {
                    // The origin says the cached body is current, but a 304
                    // carries no body to trust: re-check the bytes on disk
                    // against the stored signature first. A body tampered with
                    // locally, or a cache from before signatures existed, does
                    // not verify and is refused rather than served.
                    if verify_cache {
                        let bytes = cached_bytes.as_deref().unwrap_or_default();
                        let verified = cached_signature_line(cache_dir, &source.id, url)
                            .is_some_and(|line| crate::sign::verify(bytes, &line));
                        if !verified {
                            tracing::warn!(id = %source.id, %url, "cached body failed signature verification on 304; refusing the cache");
                            last_error = Some("cached body failed signature verification".into());
                            continue;
                        }
                    }
                    return FeedResult {
                        status: FeedStatus::NotModified,
                        bytes: body.len(),
                        body: Some(body.clone()),
                        error: None,
                    };
                }
                // Validators are only sent alongside a cached body, so a 304
                // without one is an origin misbehaving.
                None => {
                    last_error = Some("304 without a cached body".into());
                    continue;
                }
            },
            Ok(Fetched::Body { body, validators }) => {
                let text = String::from_utf8_lossy(&body).into_owned();
                // A signed source: a freshly downloaded body must match the
                // detached signature, or it is refused and the next mirror (or
                // the cached copy) used instead. Skipped when no key is
                // compiled in, so a keyless build still works. The accepted
                // signature is kept and stored beside the body so a later 304
                // or fallback can re-verify the cached bytes offline.
                let mut accepted_sig: Option<[u8; 64]> = None;
                if verify_cache {
                    match verify_body(&signature_urls(source, url), text.as_bytes(), timeout).await
                    {
                        Ok(Some(sig)) => accepted_sig = Some(sig),
                        Ok(None) => {
                            tracing::warn!(id = %source.id, %url, "feed signature did not verify; trying the next source");
                            last_error = Some("signature did not verify".into());
                            continue;
                        }
                        Err(error) => {
                            // Could not fetch the signature: treat the body as
                            // unverified and try elsewhere rather than trust it.
                            tracing::warn!(id = %source.id, %url, %error, "could not fetch feed signature; refusing the body");
                            last_error = Some(format!("signature unavailable: {error}"));
                            continue;
                        }
                    }
                }
                if let (Some(dir), Some((body_path, meta_path))) = (cache_dir, &files) {
                    let written = std::fs::create_dir_all(dir)
                        .and_then(|()| write_atomic(body_path, text.as_bytes()))
                        .and_then(|()| {
                            let meta = Meta {
                                url: url.to_string(),
                                etag: validators.etag,
                                last_modified: validators.last_modified,
                            };
                            write_atomic(meta_path, &serde_json::to_vec(&meta).unwrap_or_default())
                        })
                        .and_then(|()| match accepted_sig {
                            Some(sig) => {
                                let sidecar = SigMeta {
                                    url: url.to_string(),
                                    sig: hex::encode(sig),
                                };
                                write_atomic(
                                    &sig_path(dir, &source.id),
                                    &serde_json::to_vec(&sidecar).unwrap_or_default(),
                                )
                            }
                            // No signature (unsigned source or keyless build):
                            // drop any stale sidecar so it is not mistaken for
                            // the signature of a newer, unsigned body.
                            None => match std::fs::remove_file(sig_path(dir, &source.id)) {
                                Ok(()) => Ok(()),
                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                    Ok(())
                                }
                                Err(error) => Err(error),
                            },
                        });
                    if let Err(error) = written {
                        tracing::warn!(id = %source.id, %error, "could not cache a feed");
                    }
                }
                return FeedResult {
                    status: FeedStatus::Ok,
                    bytes: text.len(),
                    body: Some(text),
                    error: None,
                };
            }
            Err(error) => {
                last_error = Some(error.to_string());
            }
        }
    }

    // Network failed everywhere: fall back to the cached body, but a signed
    // source must first re-check those bytes against the stored signature. The
    // signature is keyed to the URL that produced the cached body (its
    // `.meta`), so a sidecar for another address is not accepted.
    match cached_bytes {
        Some(bytes) => {
            if verify_cache {
                let expected_url = stored.as_ref().map(|meta| meta.url.as_str()).unwrap_or("");
                let verified = cached_signature_line(cache_dir, &source.id, expected_url)
                    .is_some_and(|line| crate::sign::verify(&bytes, &line));
                if !verified {
                    tracing::warn!(id = %source.id, "cached body failed signature verification on fallback; refusing the cache");
                    return FeedResult {
                        status: FeedStatus::Error,
                        body: None,
                        bytes: 0,
                        error: last_error
                            .or_else(|| Some("cached body failed signature verification".into())),
                    };
                }
            }
            let body = String::from_utf8_lossy(&bytes).into_owned();
            FeedResult {
                status: FeedStatus::Cached,
                bytes: body.len(),
                body: Some(body),
                error: last_error,
            }
        }
        None => FeedResult {
            status: FeedStatus::Error,
            body: None,
            bytes: 0,
            error: last_error,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A feed origin that serves gzip with an ETag, answers a matching
    /// `If-None-Match` with 304, and records what it was asked.
    async fn origin(body: &'static str) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(body.as_bytes()).unwrap();
        let compressed = Arc::new(encoder.finish().unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let full = Arc::new(AtomicUsize::new(0));
        let not_modified = Arc::new(AtomicUsize::new(0));
        let (full_count, not_modified_count) = (Arc::clone(&full), Arc::clone(&not_modified));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let compressed = Arc::clone(&compressed);
                let full = Arc::clone(&full_count);
                let not_modified = Arc::clone(&not_modified_count);
                tokio::spawn(async move {
                    let mut request = vec![0u8; 4096];
                    let n = stream.read(&mut request).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&request[..n]).to_string();
                    assert!(request.contains("Accept-Encoding: gzip"), "{request}");
                    if request.contains("If-None-Match: \"v1\"") {
                        not_modified.fetch_add(1, Ordering::SeqCst);
                        let _ = stream
                            .write_all(b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n")
                            .await;
                    } else {
                        full.fetch_add(1, Ordering::SeqCst);
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nETag: \"v1\"\r\nContent-Length: {}\r\n\r\n",
                            compressed.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&compressed).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        (format!("http://{address}/feed.txt"), full, not_modified)
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zero-discovery-{name}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[tokio::test]
    async fn gzip_body_is_cached_then_revalidated_with_its_etag() {
        let (url, full, not_modified) = origin("vless://a\nvless://b\n").await;
        let dir = scratch("etag");
        let source = FeedSource {
            id: "limilco".into(),
            url,
            tier: 1,
            sig_url: None,
            mirrors: Vec::new(),
        };

        let first = fetch_feed(&source, Some(&dir), Duration::from_secs(5)).await;
        assert_eq!(first.status, FeedStatus::Ok);
        assert_eq!(first.body.as_deref(), Some("vless://a\nvless://b\n"));
        assert!(dir.join("limilco.txt").exists());
        assert!(dir.join("limilco.meta").exists());

        let second = fetch_feed(&source, Some(&dir), Duration::from_secs(5)).await;
        assert_eq!(second.status, FeedStatus::NotModified);
        assert_eq!(second.body.as_deref(), Some("vless://a\nvless://b\n"));
        assert_eq!(full.load(Ordering::SeqCst), 1);
        assert_eq!(not_modified.load(Ordering::SeqCst), 1);

        // A source that moved gets a full fetch, not a 304 about another file.
        let moved = FeedSource {
            url: source.url.replace("feed.txt", "other.txt"),
            ..source.clone()
        };
        let third = fetch_feed(&moved, Some(&dir), Duration::from_secs(5)).await;
        assert_eq!(third.status, FeedStatus::Ok);
        assert_eq!(full.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_network_failure_falls_back_to_the_cache() {
        let dir = scratch("fallback");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("src.txt"), "trojan://cached\n").unwrap();
        // A port nothing listens on.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let source = FeedSource {
            id: "src".into(),
            url: format!("http://127.0.0.1:{port}/feed"),
            tier: 1,
            sig_url: None,
            mirrors: Vec::new(),
        };
        let result = fetch_feed(&source, Some(&dir), Duration::from_secs(3)).await;
        assert_eq!(result.status, FeedStatus::Cached);
        assert_eq!(result.body.as_deref(), Some("trojan://cached\n"));
        assert!(result.error.is_some());

        std::fs::remove_file(dir.join("src.txt")).unwrap();
        let result = fetch_feed(&source, Some(&dir), Duration::from_secs(3)).await;
        assert_eq!(result.status, FeedStatus::Error);
        assert!(result.body.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A filtered host must not leave discovery with nothing to read: the
    /// mirror carries the same feed.
    #[tokio::test]
    async fn a_mirror_is_used_when_the_primary_is_filtered() {
        let (mirror, full, _not_modified) = origin("vless://mirrored\n").await;
        // A port nothing listens on stands in for a blocked host.
        let dead = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let dir = scratch("mirror");
        let source = FeedSource {
            id: "mirrored".into(),
            url: format!("http://127.0.0.1:{dead}/feed.txt"),
            tier: 1,
            sig_url: None,
            mirrors: vec![mirror],
        };
        let first = fetch_feed(&source, Some(&dir), Duration::from_secs(3)).await;
        assert_eq!(first.status, FeedStatus::Ok);
        assert_eq!(first.body.as_deref(), Some("vless://mirrored\n"));
        // The mirror is what answered, so its validators are replayed next
        // time and the body is fetched once.
        let second = fetch_feed(&source, Some(&dir), Duration::from_secs(3)).await;
        assert_eq!(second.status, FeedStatus::NotModified);
        assert_eq!(full.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_signature_is_looked_for_on_the_host_that_served_the_body_first() {
        let source = FeedSource {
            id: "f".into(),
            url: "https://primary.example/f.txt".into(),
            tier: 0,
            sig_url: Some("https://primary.example/f.txt.sig".into()),
            mirrors: vec!["https://mirror.example/f.txt".into()],
        };
        // Body from the mirror: its own signature first, then the primary's.
        assert_eq!(
            signature_urls(&source, "https://mirror.example/f.txt"),
            [
                "https://mirror.example/f.txt.sig",
                "https://primary.example/f.txt.sig"
            ]
        );
        // Body from the primary: nothing listed twice.
        assert_eq!(
            signature_urls(&source, "https://primary.example/f.txt"),
            [
                "https://primary.example/f.txt.sig",
                "https://mirror.example/f.txt.sig"
            ]
        );
        // A signature that does not follow `<url>.sig` is used as given.
        let odd = FeedSource {
            sig_url: Some("https://keys.example/f.sig".into()),
            ..source.clone()
        };
        assert_eq!(
            signature_urls(&odd, "https://mirror.example/f.txt"),
            ["https://keys.example/f.sig"]
        );
        // No signature, no addresses.
        let plain = FeedSource {
            sig_url: None,
            ..source
        };
        assert!(signature_urls(&plain, "https://mirror.example/f.txt").is_empty());
    }

    #[tokio::test]
    async fn an_unreachable_signature_is_an_error_not_a_pass() {
        let dead = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let urls = [
            format!("http://127.0.0.1:{dead}/a.sig"),
            format!("http://127.0.0.1:{dead}/b.sig"),
        ];
        let result = verify_body(&urls, b"body", Duration::from_secs(2)).await;
        assert!(
            result.is_err(),
            "no signature fetched means unverified: {result:?}"
        );
        assert!(verify_body(&[], b"body", Duration::from_secs(2))
            .await
            .is_err());
    }

    /// A cached body that was tampered with on disk must not be served when
    /// the origin answers `304 Not Modified`. The 304 carries no body, so the
    /// only thing keeping the cache honest is the stored signature: here it
    /// does not match the (injected) cached bytes, so the cache is refused and
    /// the result is an error rather than the tampered body.
    #[tokio::test]
    async fn a_tampered_cached_body_is_refused_on_a_304() {
        let (url, full, not_modified) = origin("vless://original\n").await;
        let dir = scratch("tampered304");
        std::fs::create_dir_all(&dir).unwrap();
        let id = "tampered";

        // A cached body that does not match the signature stored beside it.
        std::fs::write(dir.join(format!("{id}.txt")), "vless://injected\n").unwrap();
        let meta = Meta {
            url: url.clone(),
            etag: Some("\"v1\"".into()),
            last_modified: None,
        };
        std::fs::write(
            dir.join(format!("{id}.meta")),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
        // A well-formed signature that does not verify the cached bytes.
        let sidecar = SigMeta {
            url: url.clone(),
            sig: "00".repeat(64),
        };
        std::fs::write(
            dir.join(format!("{id}.sig")),
            serde_json::to_vec(&sidecar).unwrap(),
        )
        .unwrap();

        let source = FeedSource {
            id: id.into(),
            url: url.clone(),
            tier: 1,
            sig_url: Some(format!("{url}.sig")),
            mirrors: Vec::new(),
        };
        let result = fetch_feed(&source, Some(&dir), Duration::from_secs(5)).await;

        // The origin confirmed the cached body is current (one 304, no full
        // fetch), but its signature does not match, so nothing is served.
        assert_eq!(not_modified.load(Ordering::SeqCst), 1);
        assert_eq!(full.load(Ordering::SeqCst), 0);
        assert_eq!(result.status, FeedStatus::Error);
        assert!(result.body.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_ids_cannot_leave_the_cache_directory() {
        assert_eq!(cache_stem("limilco_1"), "limilco_1");
        let stem = cache_stem("../../etc/passwd");
        assert!(stem.starts_with("feed-"));
        assert!(!stem.contains('/'));
        assert!(cache_stem("").starts_with("feed-"));
    }
}

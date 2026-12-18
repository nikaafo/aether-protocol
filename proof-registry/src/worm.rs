//! Write-once evidence storage.
//!
//! Local disk is for dev/demo: it enforces create-once and read-only files, but
//! an operator with root can rewrite them. Production uses S3 with Object Lock
//! (COMPLIANCE) enabled on the bucket; the application writes with
//! `PutMode::Create`, so it can never overwrite an existing key.
//!
//! Object Lock retention is a **bucket default** (`infra/terraform/s3-evidence`).
//! Per-object retention would need `x-amz-object-lock-*` headers that
//! `object_store` does not expose; the bucket default is the guarantee.

use std::path::{Path, PathBuf};

#[derive(Clone)]
pub enum WormStore {
    Local(PathBuf),
    #[cfg(feature = "s3")]
    S3(S3Worm),
}

impl WormStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::Local(root.into())
    }

    /// `PLATFORM_WORM_BUCKET` selects S3; otherwise `PLATFORM_WORM_DIR` selects
    /// local. A bucket configured in a binary built without `--features s3` is
    /// an error, not a silent fallback to disk.
    pub fn from_env() -> Option<Self> {
        if let Some(bucket) = env("PLATFORM_WORM_BUCKET") {
            #[cfg(feature = "s3")]
            {
                match S3Worm::from_env(bucket) {
                    Ok(store) => return Some(Self::S3(store)),
                    Err(error) => {
                        tracing::error!(%error, "S3 WORM configuration is invalid");
                        return None;
                    }
                }
            }
            #[cfg(not(feature = "s3"))]
            {
                tracing::error!(
                    %bucket,
                    "PLATFORM_WORM_BUCKET is set, but the binary was built without feature `s3`"
                );
                return None;
            }
        }
        env("PLATFORM_WORM_DIR").map(Self::new)
    }

    pub fn backend(&self) -> &'static str {
        match self {
            Self::Local(_) => "local",
            #[cfg(feature = "s3")]
            Self::S3(_) => "s3-object-lock",
        }
    }

    pub fn is_s3(&self) -> bool {
        #[cfg(feature = "s3")]
        {
            matches!(self, Self::S3(_))
        }
        #[cfg(not(feature = "s3"))]
        {
            false
        }
    }

    pub fn put(&self, key: &str, bytes: &[u8]) -> Result<PathBuf, String> {
        validate_key(key)?;
        match self {
            Self::Local(root) => local_put(root, key, bytes),
            #[cfg(feature = "s3")]
            Self::S3(store) => store.put(key, bytes),
        }
    }

    pub fn exists(&self, key: &str) -> bool {
        if validate_key(key).is_err() {
            return false;
        }
        match self {
            Self::Local(root) => root.join(key).is_file(),
            #[cfg(feature = "s3")]
            Self::S3(store) => store.exists(key),
        }
    }

    /// A real path for local, an `s3://bucket/key` label for S3.
    pub fn path(&self, key: &str) -> PathBuf {
        match self {
            Self::Local(root) => root.join(key),
            #[cfg(feature = "s3")]
            Self::S3(store) => PathBuf::from(store.location(key)),
        }
    }
}

fn validate_key(key: &str) -> Result<&str, String> {
    if key.is_empty() || key.starts_with('/') || key.contains("..") || key.contains('\\') {
        return Err("invalid WORM key".into());
    }
    Ok(key)
}

fn local_put(root: &Path, key: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    let path = root.join(key);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    if path.exists() {
        return Err(format!("WORM object already exists: {key}"));
    }
    std::fs::write(&path, bytes).map_err(|error| error.to_string())?;
    let mut permissions = std::fs::metadata(&path)
        .map_err(|error| error.to_string())?
        .permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions).map_err(|error| error.to_string())?;
    Ok(path)
}

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[cfg(feature = "s3")]
#[derive(Clone)]
pub struct S3Worm {
    bucket: String,
    prefix: String,
    store: std::sync::Arc<dyn object_store::ObjectStore>,
}

#[cfg(feature = "s3")]
impl S3Worm {
    pub fn from_env(bucket: String) -> Result<Self, String> {
        use object_store::aws::AmazonS3Builder;

        let region = env("PLATFORM_WORM_REGION").unwrap_or_else(|| "us-east-1".into());
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(&bucket)
            .with_region(region);
        if let Some(endpoint) = env("PLATFORM_WORM_ENDPOINT") {
            let allow_http = endpoint.starts_with("http://");
            builder = builder.with_endpoint(endpoint).with_allow_http(allow_http);
        }
        if let (Some(access), Some(secret)) = (
            env("PLATFORM_WORM_ACCESS_KEY"),
            env("PLATFORM_WORM_SECRET_KEY"),
        ) {
            builder = builder
                .with_access_key_id(access)
                .with_secret_access_key(secret);
        }
        let store = builder.build().map_err(|error| error.to_string())?;
        Ok(Self {
            prefix: env("PLATFORM_WORM_PREFIX").unwrap_or_else(|| "proofs".into()),
            bucket,
            store: std::sync::Arc::new(store),
        })
    }

    fn object_key(&self, key: &str) -> String {
        format!(
            "{}/{}",
            self.prefix.trim_matches('/'),
            key.trim_start_matches('/')
        )
    }

    pub fn location(&self, key: &str) -> String {
        format!("s3://{}/{}", self.bucket, self.object_key(key))
    }

    fn put(&self, key: &str, bytes: &[u8]) -> Result<PathBuf, String> {
        use object_store::{path::Path as ObjectPath, PutMode, PutOptions, PutPayload};

        let store = self.store.clone();
        let path = ObjectPath::from(self.object_key(key));
        let location = self.location(key);
        let payload = PutPayload::from(bytes.to_vec());
        blocking(async move {
            match store
                .put_opts(
                    &path,
                    payload,
                    PutOptions {
                        mode: PutMode::Create,
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(_) => Ok(PathBuf::from(location)),
                Err(object_store::Error::AlreadyExists { .. }) => {
                    Err(format!("WORM object already exists: {path}"))
                }
                Err(error) => Err(error.to_string()),
            }
        })
    }

    fn exists(&self, key: &str) -> bool {
        use object_store::{path::Path as ObjectPath, ObjectStoreExt};

        let store = self.store.clone();
        let path = ObjectPath::from(self.object_key(key));
        match blocking(async move {
            match store.head(&path).await {
                Ok(_) => Ok(true),
                Err(object_store::Error::NotFound { .. }) => Ok(false),
                Err(error) => Err(error.to_string()),
            }
        }) {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(%error, key, "S3 WORM head failed");
                false
            }
        }
    }
}

/// Run a future on a dedicated current-thread runtime. The store API is
/// synchronous (`Store::create` is called from tests and from the async trait),
/// so this is the smallest correct bridge; callers may still wrap it in
/// `spawn_blocking` for latency isolation.
#[cfg(feature = "s3")]
fn blocking<T, F>(future: F) -> Result<T, String>
where
    T: Send + 'static,
    F: std::future::Future<Output = Result<T, String>> + Send + 'static,
{
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        runtime.block_on(future)
    })
    .join()
    .map_err(|_| "WORM worker thread panicked".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_once_and_rejects_overwrite() {
        let root = std::env::temp_dir().join(format!("dd-worm-{}", uuid::Uuid::new_v4()));
        let store = WormStore::new(&root);
        assert_eq!(store.backend(), "local");
        assert!(!store.is_s3());
        let path = store.put("proofs/a.json", b"{}").unwrap();
        assert!(path.exists());
        assert!(store.exists("proofs/a.json"));
        assert!(store.put("proofs/a.json", b"changed").is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn rejects_traversal_and_absolute_keys() {
        let root = std::env::temp_dir().join(format!("dd-worm-{}", uuid::Uuid::new_v4()));
        let store = WormStore::new(&root);
        assert!(store.put("../escape", b"x").is_err());
        assert!(store.put("/absolute", b"x").is_err());
        assert!(store.put("a\\b", b"x").is_err());
        assert!(!store.exists("../escape"));
        let _ = std::fs::remove_dir_all(root);
    }
}

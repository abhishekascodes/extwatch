use thiserror::Error;

#[derive(Debug, Error)]
pub enum ExtwatchError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Invalid CRX3 archive: {0}")]
    InvalidCrx(String),

    #[error("Unsafe archive entry path (Zip Slip blocked): {0}")]
    UnsafeArchivePath(String),

    #[error("Archive exceeds safety limit: {0}")]
    ArchiveLimitExceeded(String),

    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Unsupported input format: {0}")]
    UnsupportedInput(String),
}

pub type Result<T> = std::result::Result<T, ExtwatchError>;

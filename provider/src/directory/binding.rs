//! Keep the input reservation independent of Zitadel's delayed projections.
use std::{
    fs::{self, File},
    io::{ErrorKind, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

use super::{DirectoryError, INVITED_ACCOUNT, INVITED_ORGANIZATION, numeric_id, private_secret};

pub(super) struct Store {
    secret: String,
    root: PathBuf,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
pub(super) enum Phase {
    Reserved,
    Created,
    Marked,
    Removed,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Binding {
    pub inputs: String,
    pub generation: String,
    pub phase: Phase,
}

impl Binding {
    pub fn reserve(inputs: String) -> Self {
        Self {
            inputs,
            generation: Uuid::new_v4().to_string(),
            phase: Phase::Reserved,
        }
    }
}

impl Store {
    pub fn open(
        secret: &Path,
        root: PathBuf,
        token: &reqwest::header::HeaderValue,
    ) -> anyhow::Result<Self> {
        let metadata = fs::metadata(&root)?;
        anyhow::ensure!(
            metadata.is_dir()
                && metadata.uid() == rustix::process::geteuid().as_raw()
                && metadata.mode() & 0o077 == 0,
            "invitation state directory must be private and owned by the service user"
        );
        let store = Self {
            secret: private_secret(secret)?,
            root,
        };
        anyhow::ensure!(
            token.as_bytes().strip_prefix(b"Bearer ") != Some(store.secret.as_bytes()),
            "invitation secret must differ from the directory credential"
        );
        tempfile::NamedTempFile::new_in(&store.root)?;
        Ok(store)
    }

    // Serialize across processes using the same volume, including after a
    // restart. Opening the directory separately gives each call its own lock.
    pub async fn lock(&self) -> Result<File, DirectoryError> {
        let file = File::open(&self.root).map_err(|_| DirectoryError::Unavailable)?;
        for _ in 0..200 {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(25)).await
                }
                Err(_) => return Err(DirectoryError::Unavailable),
            }
        }
        Err(DirectoryError::Unavailable)
    }

    pub fn read(&self, id: &str) -> Result<Option<Binding>, DirectoryError> {
        match fs::read(self.root.join(id)) {
            Ok(data) => serde_json::from_slice(&data)
                .map(Some)
                .map_err(|_| DirectoryError::Uncertain),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Err(DirectoryError::Uncertain),
        }
    }

    // Both the contents and the rename must survive a crash before proceeding.
    pub fn save(&self, id: &str, binding: &Binding) -> Result<(), DirectoryError> {
        let write = || -> std::io::Result<()> {
            let mut file = tempfile::NamedTempFile::new_in(&self.root)?;
            file.write_all(&serde_json::to_vec(binding)?)?;
            file.as_file().sync_all()?;
            file.persist(self.root.join(id))?;
            File::open(&self.root)?.sync_all()
        };
        write().map_err(|_| DirectoryError::Uncertain)
    }

    fn mac(&self, parts: &[&str]) -> Hmac<Sha256> {
        let mut mac =
            Hmac::new_from_slice(self.secret.as_bytes()).expect("HMAC accepts any key length");
        for part in parts {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        mac
    }

    pub fn organization(&self, issuer: &str, key: &str) -> String {
        numeric_id(
            '8',
            &self
                .mac(&[INVITED_ORGANIZATION, issuer, key])
                .finalize()
                .into_bytes(),
        )
    }

    pub fn inputs(&self, issuer: &str, key: &str, fields: [&str; 4]) -> String {
        let [name, email, given, family] = fields;
        hex::encode(
            self.mac(&["inputs-v1", issuer, key, name, email, given, family])
                .finalize()
                .into_bytes(),
        )
    }

    pub fn subject(&self, issuer: &str, key: &str, inputs: &str) -> String {
        numeric_id(
            '7',
            &self
                .mac(&[INVITED_ACCOUNT, issuer, key, inputs])
                .finalize()
                .into_bytes(),
        )
    }

    pub fn marker(&self, key: &str, id: &str, binding: &Binding) -> Hmac<Sha256> {
        self.mac(&["marker-v1", key, id, &binding.inputs, &binding.generation])
    }
}

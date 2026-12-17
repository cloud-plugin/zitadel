//! Stateless invitation identifiers and authenticated input digests.
use std::path::Path;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::{INVITED_ACCOUNT, INVITED_ORGANIZATION, numeric_id, private_secret};

pub(super) struct DerivationKey {
    secret: zeroize::Zeroizing<String>,
}

impl DerivationKey {
    pub fn open(secret: &Path, token: &reqwest::header::HeaderValue) -> anyhow::Result<Self> {
        let secret = private_secret(secret)?;
        anyhow::ensure!(
            token.as_bytes().strip_prefix(b"Bearer ") != Some(secret.as_bytes()),
            "invitation secret must differ from the directory credential"
        );
        Ok(Self { secret })
    }

    pub fn check_grpc_token(&self, token: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.secret.as_str() != token,
            "invitation secret must differ from the Core-to-provider credential"
        );
        Ok(())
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

    pub fn subject(&self, issuer: &str, key: &str) -> String {
        numeric_id(
            '7',
            &self
                .mac(&[INVITED_ACCOUNT, issuer, key])
                .finalize()
                .into_bytes(),
        )
    }

    pub fn inputs(&self, issuer: &str, key: &str, fields: [&str; 4]) -> String {
        let [name, email, given, family] = fields;
        hex::encode(
            self.mac(&[
                "inputs-v1",
                issuer,
                key,
                name,
                &email.to_ascii_lowercase(),
                given,
                family,
            ])
            .finalize()
            .into_bytes(),
        )
    }

    // Carry the digest alongside its MAC so that a different authentic
    // binding can be distinguished from arbitrary tenant-written metadata.
    pub fn marker(&self, key: &str, id: &str, inputs: &str) -> Vec<u8> {
        let mut bytes = inputs.as_bytes().to_vec();
        bytes.extend(
            self.mac(&["marker-v2", key, id, inputs])
                .finalize()
                .into_bytes(),
        );
        bytes
    }

    pub fn authenticated_inputs<'a>(
        &self,
        key: &str,
        id: &str,
        value: &'a [u8],
    ) -> Option<&'a str> {
        let (digest, tag) = value.split_at_checked(64)?;
        let inputs = std::str::from_utf8(digest).ok()?;
        self.mac(&["marker-v2", key, id, inputs])
            .verify_slice(tag)
            .ok()?;
        Some(inputs)
    }
}

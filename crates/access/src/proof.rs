use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    Error, Result,
    auth::{INVITE, token_hash},
    validate_label,
};

pub const PROOF_WINDOW_SECS: i64 = 60;

/// Device-created payload. The invitation is supplied separately and never serialized here.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub request_id: Uuid,
    pub public_key: [u8; 32],
    pub model: String,
    pub os: String,
    pub signature: Vec<u8>,
}

impl Claim {
    /// Client convenience method. A remote server must never receive the private key.
    pub fn sign(
        invite: &str,
        request_id: Uuid,
        model: &str,
        os: &str,
        key: &SigningKey,
    ) -> Result<Self> {
        let mut claim = Self {
            request_id,
            public_key: key.verifying_key().to_bytes(),
            model: model.to_owned(),
            os: os.to_owned(),
            signature: Vec::new(),
        };
        claim.signature = key.sign(&claim.signing_bytes(invite)?).to_bytes().to_vec();
        Ok(claim)
    }

    /// Canonical bytes for a platform keystore. Labels are length-prefixed UTF-8.
    pub fn signing_bytes(&self, invite: &str) -> Result<Vec<u8>> {
        validate_label(&self.model)?;
        validate_label(&self.os)?;
        if self.request_id.is_nil() {
            return Err(Error::Invalid);
        }
        let hash = token_hash(invite, INVITE).ok_or(Error::InvalidInvite)?;
        let mut bytes = b"waymesh:claim:v1\0".to_vec();
        bytes.extend_from_slice(&hash);
        bytes.extend_from_slice(self.request_id.as_bytes());
        bytes.extend_from_slice(&self.public_key);
        for label in [&self.model, &self.os] {
            bytes.extend_from_slice(&(label.len() as u32).to_be_bytes());
            bytes.extend_from_slice(label.as_bytes());
        }
        Ok(bytes)
    }

    pub(crate) fn verify(&self, invite: &str) -> Result<[u8; 32]> {
        let bytes = self.signing_bytes(invite)?;
        verify(&self.public_key, &self.signature, &bytes)?;
        Ok(Sha256::new()
            .chain_update(bytes)
            .chain_update(&self.signature)
            .finalize()
            .into())
    }
}

/// A fresh, one-use Ed25519 proof scoped to profile retrieval.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceProof {
    pub device_id: Uuid,
    pub nonce: Uuid,
    pub issued_at: i64,
    pub signature: Vec<u8>,
}

impl DeviceProof {
    pub fn sign(device_id: Uuid, nonce: Uuid, issued_at: i64, key: &SigningKey) -> Self {
        let mut proof = Self {
            device_id,
            nonce,
            issued_at,
            signature: Vec::new(),
        };
        proof.signature = key.sign(&proof.signing_bytes()).to_bytes().to_vec();
        proof
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"waymesh:profile:v1\0".to_vec();
        bytes.extend_from_slice(self.device_id.as_bytes());
        bytes.extend_from_slice(self.nonce.as_bytes());
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes
    }

    pub(crate) fn verify(&self, public_key: &[u8; 32], now: i64) -> Result<()> {
        if self.nonce.is_nil()
            || self.issued_at < 0
            || self.issued_at.abs_diff(now) > PROOF_WINDOW_SECS as u64
        {
            return Err(Error::InvalidProof);
        }
        verify(public_key, &self.signature, &self.signing_bytes())
    }
}

fn verify(public_key: &[u8; 32], signature: &[u8], message: &[u8]) -> Result<()> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| Error::InvalidProof)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::InvalidProof)?;
    key.verify_strict(message, &signature)
        .map_err(|_| Error::InvalidProof)
}

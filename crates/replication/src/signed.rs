#![doc = include_str!("../SIGNED.md")]

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey, pkcs8::EncodePublicKey};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{Configuration, Error};

const DOMAIN: &[u8] = b"waymesh/network-snapshot/v1\0";
const HEADER_BYTES: usize = DOMAIN.len() + 16 + 8 + 32;
const SIGNATURE_BYTES: usize = 64;
pub const MAX_CIPHERTEXT_BYTES: usize = 240 * 1024;
pub(super) const MAX_RECORD_BYTES: usize = HEADER_BYTES + MAX_CIPHERTEXT_BYTES + SIGNATURE_BYTES;
const _: () = assert!(MAX_RECORD_BYTES <= crate::quorum::MAX_ENTRY_BYTES);

/// A bounded, signed full snapshot. This crate never interprets the payload.
#[derive(Clone, Eq, PartialEq)]
pub struct SignedSnapshot {
    network_id: Uuid,
    expected_version: u64,
    previous_hash: [u8; 32],
    ciphertext: Vec<u8>,
    signature: [u8; SIGNATURE_BYTES],
}

impl fmt::Debug for SignedSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedSnapshot")
            .field("network_id", &self.network_id)
            .field("expected_version", &self.expected_version)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

fn owner_key(bytes: [u8; 32]) -> Result<VerifyingKey, Error> {
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Signature)?;
    if key.is_weak() {
        return Err(Error::Signature);
    }
    Ok(key)
}

// Compare the pinned Ed25519 key with TLS keys using their DER SPKI, never
// certificate bytes. Different certificates may have the same public key.
pub(crate) fn owner_spki(pin: [u8; 32]) -> Result<Vec<u8>, Error> {
    owner_key(pin)?
        .to_public_key_der()
        .map(|doc| doc.as_bytes().to_vec())
        .map_err(|_| Error::Signature)
}

pub(super) fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (value, rest) = input.split_first_chunk().ok_or(Error::Encoding)?;
    *input = rest;
    Ok(*value)
}

impl SignedSnapshot {
    /// Owner-side helper. Encrypt the full image outside this library first.
    pub fn sign(
        network_id: Uuid,
        expected_version: u64,
        previous_hash: [u8; 32],
        ciphertext: Vec<u8>,
        owner: &SigningKey,
    ) -> Result<Self, Error> {
        let mut record = Self {
            network_id,
            expected_version,
            previous_hash,
            ciphertext,
            signature: [0; SIGNATURE_BYTES],
        };
        record.validate_shape()?;
        record.signature = owner.sign(&record.message()).to_bytes();
        Ok(record)
    }

    fn validate_shape(&self) -> Result<(), Error> {
        if self.network_id.is_nil() {
            return Err(Error::InvalidId);
        }
        if self.ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(Error::TooLarge);
        }
        if self.ciphertext.is_empty()
            || (self.expected_version == 0) != (self.previous_hash == [0; 32])
        {
            return Err(Error::Encoding);
        }
        self.expected_version
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        Ok(())
    }

    fn message(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_BYTES + self.ciphertext.len() + SIGNATURE_BYTES);
        bytes.extend_from_slice(DOMAIN);
        bytes.extend_from_slice(self.network_id.as_bytes());
        bytes.extend_from_slice(&self.expected_version.to_be_bytes());
        bytes.extend_from_slice(&self.previous_hash);
        bytes.extend_from_slice(&self.ciphertext);
        bytes
    }

    /// The canonical record, including the Ed25519 signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.message();
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    /// Verify a detached record against independently provisioned trust.
    /// This alone cannot establish commitment, continuity or freshness.
    pub fn from_bytes(network_id: Uuid, owner: [u8; 32], bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Error::TooLarge);
        }
        let mut input = bytes.strip_prefix(DOMAIN).ok_or(Error::Encoding)?;
        let network = Uuid::from_bytes(take(&mut input)?);
        let expected_version = u64::from_be_bytes(take(&mut input)?);
        let previous_hash = take(&mut input)?;
        let (ciphertext, signature) = input.split_last_chunk().ok_or(Error::Encoding)?;
        let record = Self {
            network_id: network,
            expected_version,
            previous_hash,
            ciphertext: ciphertext.to_vec(),
            signature: *signature,
        };
        record.verify(network_id, owner)?;
        Ok(record)
    }

    fn verify(&self, network_id: Uuid, owner: [u8; 32]) -> Result<(), Error> {
        self.validate_shape()?;
        if self.network_id != network_id {
            return Err(Error::WrongNetwork);
        }
        owner_key(owner)?
            .verify_strict(&self.message(), &Signature::from_bytes(&self.signature))
            .map_err(|_| Error::Signature)
    }

    pub fn expected_version(&self) -> u64 {
        self.expected_version
    }

    pub fn previous_hash(&self) -> [u8; 32] {
        self.previous_hash
    }

    pub fn record_hash(&self) -> [u8; 32] {
        Sha256::digest(self.to_bytes()).into()
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Authority {
    key: [u8; 32],
    latest: Option<SignedSnapshot>,
}

impl Configuration {
    pub(super) fn bootstrap(network: Uuid, owner: Option<[u8; 32]>) -> Result<Self, Error> {
        let mut state = Self::new(network)?;
        if let Some(key) = owner {
            owner_key(key)?;
            state.signed = Some(Box::new(Authority { key, latest: None }));
        }
        Ok(state)
    }

    /// None selects the original public policy state machine.
    pub fn owner_key(&self) -> Option<[u8; 32]> {
        self.signed.as_ref().map(|state| state.key)
    }

    /// Latest local signed record. Never use a local view as proof of freshness.
    pub fn signed_snapshot(&self) -> Option<&SignedSnapshot> {
        self.signed.as_ref()?.latest.as_ref()
    }

    pub(super) fn check_signed(&self, record: &SignedSnapshot) -> Result<(), Error> {
        record.verify(self.network_id, self.owner_key().ok_or(Error::Mode)?)?;
        self.check_link(record)
    }

    pub(super) fn check_link(&self, record: &SignedSnapshot) -> Result<(), Error> {
        if record.expected_version != self.version()
            || record.previous_hash
                != self
                    .signed_snapshot()
                    .map_or([0; 32], SignedSnapshot::record_hash)
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    // Only after verification and a successful CAS, or exact checkpoint recovery.
    pub(super) fn set_verified(&mut self, record: SignedSnapshot) -> Result<u64, Error> {
        let state = self.signed.as_mut().ok_or(Error::Mode)?;
        let version = record
            .expected_version
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        state.latest = Some(record);
        self.data.version = version;
        Ok(version)
    }
}

#[cfg(test)]
mod tests;

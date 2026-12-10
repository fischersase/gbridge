//! OS-protected secret storage (`NFR-SEC-002`: Windows Credential Manager / Linux Secret Service).
//!
//! Private identity keys are stored exclusively in the OS keyring (or [`MemorySecretStore`] in
//! automated tests) and wrapped in [`Zeroizing`] buffers in memory—never written plaintext to disk.

use std::collections::HashMap;
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Default service identifier used in Windows Credential Manager and Linux Secret Service.
pub const KEYRING_SERVICE_NAME: &str = "dev.gbridge.core";

/// Abstract secret storage interface for device private keys and pairing credentials.
pub trait SecretStore: Send + Sync {
    /// Retrieve secret bytes for `account`, returning `Ok(None)` if not present.
    ///
    /// # Errors
    /// Returns [`CryptoError::SecretStore`] if the underlying keyring backend fails.
    fn get_secret(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError>;

    /// Store or overwrite secret bytes for `account`.
    ///
    /// # Errors
    /// Returns [`CryptoError::SecretStore`] if persisting to the keyring backend fails.
    fn set_secret(&self, account: &str, secret: &[u8]) -> Result<(), CryptoError>;

    /// Delete any secret stored under `account` (idempotent if already absent).
    ///
    /// # Errors
    /// Returns [`CryptoError::SecretStore`] if deletion fails on the backend.
    fn delete_secret(&self, account: &str) -> Result<(), CryptoError>;
}

/// In-memory [`SecretStore`] for deterministic unit/integration tests without a desktop keyring daemon.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
}

impl MemorySecretStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl std::fmt::Debug for MemorySecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.entries.lock().map_or(0, |g| g.len());
        f.debug_struct("MemorySecretStore")
            .field("entry_count", &count)
            .finish()
    }
}

impl SecretStore for MemorySecretStore {
    fn get_secret(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| CryptoError::SecretStore("memory store lock poisoned".to_owned()))?;
        Ok(guard.get(account).cloned())
    }

    fn set_secret(&self, account: &str, secret: &[u8]) -> Result<(), CryptoError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| CryptoError::SecretStore("memory store lock poisoned".to_owned()))?;
        guard.insert(account.to_owned(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn delete_secret(&self, account: &str) -> Result<(), CryptoError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| CryptoError::SecretStore("memory store lock poisoned".to_owned()))?;
        guard.remove(account);
        Ok(())
    }
}

/// Production [`SecretStore`] backed by Windows Credential Manager or Linux Secret Service.
#[derive(Debug, Clone)]
pub struct OsKeyringStore {
    service: String,
}

impl Default for OsKeyringStore {
    fn default() -> Self {
        Self::new(KEYRING_SERVICE_NAME)
    }
}

impl OsKeyringStore {
    /// Construct a keyring store scoped to `service`.
    #[must_use]
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// Configured keyring service namespace.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
impl SecretStore for OsKeyringStore {
    fn get_secret(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
        let entry = keyring::Entry::new(&self.service, account)
            .map_err(|e| CryptoError::SecretStore(e.to_string()))?;
        match entry.get_secret() {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(CryptoError::SecretStore(err.to_string())),
        }
    }

    fn set_secret(&self, account: &str, secret: &[u8]) -> Result<(), CryptoError> {
        let entry = keyring::Entry::new(&self.service, account)
            .map_err(|e| CryptoError::SecretStore(e.to_string()))?;
        entry
            .set_secret(secret)
            .map_err(|e| CryptoError::SecretStore(e.to_string()))
    }

    fn delete_secret(&self, account: &str) -> Result<(), CryptoError> {
        let entry = keyring::Entry::new(&self.service, account)
            .map_err(|e| CryptoError::SecretStore(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(CryptoError::SecretStore(err.to_string())),
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
impl SecretStore for OsKeyringStore {
    fn get_secret(&self, _account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
        Err(CryptoError::SecretStore(
            "OS keyring backend is only configured for Windows and Linux".to_owned(),
        ))
    }

    fn set_secret(&self, _account: &str, _secret: &[u8]) -> Result<(), CryptoError> {
        Err(CryptoError::SecretStore(
            "OS keyring backend is only configured for Windows and Linux".to_owned(),
        ))
    }

    fn delete_secret(&self, _account: &str) -> Result<(), CryptoError> {
        Err(CryptoError::SecretStore(
            "OS keyring backend is only configured for Windows and Linux".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_secret_store_roundtrips_and_redacts_debug() {
        let store = MemorySecretStore::new();
        assert_eq!(store.get_secret("ed25519-id").expect("get missing"), None);

        let secret = b"super-secret-private-key-material";
        store.set_secret("ed25519-id", secret).expect("set");

        let debug_repr = format!("{store:?}");
        assert!(!debug_repr.contains("super-secret"));

        let loaded = store
            .get_secret("ed25519-id")
            .expect("get")
            .expect("present");
        assert_eq!(loaded.as_slice(), secret);

        store.delete_secret("ed25519-id").expect("delete");
        assert_eq!(store.get_secret("ed25519-id").expect("deleted"), None);
    }
}

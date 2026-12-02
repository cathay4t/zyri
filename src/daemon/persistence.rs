// SPDX-License-Identifier: Apache-2.0

#[cfg(feature = "core-network")]
use std::collections::BTreeMap;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
#[cfg(feature = "core-network")]
use zyri::{DhcpLease4, DhcpLease6};
use zyri::{
    Error, ErrorCause, ErrorCode, ErrorContext, NetworkState, Retryability,
};
use zyri_ipc::{
    NetworkState as NipartNetworkState, PersistenceSource, PersistenceState,
    PersistenceStatus, RestorePolicy,
};

const STATE_FORMAT_VERSION: u16 = 1;
const MAX_STATE_FILE_BYTES: u64 = 1024 * 1024;
const CURRENT_CONFIG_FILE: &str = "configuration.yml";
const LAST_GOOD_CONFIG_FILE: &str = "configuration.last-good.yml";
const APPLIED_CONFIG_FILE: &str = "applied.yml";
const APPLIED_SECRETS_FILE: &str = "applied.secrets.yml";
const APPLIED_LAST_GOOD_CONFIG_FILE: &str = "applied.last-good.yml";
const APPLIED_LAST_GOOD_SECRETS_FILE: &str = "applied.last-good.secrets.yml";

type AppliedFileBackup = Vec<(PathBuf, Option<Vec<u8>>)>;
const SECRET_DIRECTORY: &str = "secrets";
#[cfg(feature = "core-network")]
const DHCP_LEASES_FILE: &str = "dhcp4-leases.yml";
#[cfg(feature = "core-network")]
const DHCP6_LEASES_FILE: &str = "dhcp6-leases.yml";
#[cfg(feature = "core-network")]
const PENDING_DIRECTORY: &str = "pending";
const QUARANTINE_DIRECTORY: &str = "quarantine";
const SECRET_BYTES: usize = 32;

static TEMPORARY_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(1);
#[cfg(test)]
thread_local! {
    static FAIL_CURRENT_WRITE_AFTER_RENAME: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Desired configuration loaded from, or ready to be written to, durable
/// storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoadedConfiguration {
    pub revision: u64,
    pub desired: NetworkState,
    secret_file: String,
}

impl LoadedConfiguration {
    #[cfg_attr(not(feature = "core-network"), allow(dead_code))]
    pub(crate) fn new(revision: u64, desired: NetworkState) -> Self {
        Self {
            revision,
            desired,
            secret_file: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigurationSnapshot {
    format_version: u16,
    revision: u64,
    desired: NetworkState,
    secret_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretSnapshot {
    format_version: u16,
    control_plane_secret: String,
}

#[cfg(feature = "core-network")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DhcpLeaseSnapshot {
    format_version: u16,
    leases: Vec<DhcpLease4>,
}

#[cfg(feature = "core-network")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dhcp6LeaseSnapshot {
    format_version: u16,
    leases: Vec<DhcpLease6>,
}

/// One network transaction that has not yet completed durable commit.
#[cfg(feature = "core-network")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingTransaction {
    pub id: u64,
    pub base_revision: u64,
    pub target: NetworkState,
    path: PathBuf,
}

#[cfg(feature = "core-network")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingTransactionSnapshot {
    format_version: u16,
    transaction_id: u64,
    base_revision: u64,
    target: NetworkState,
}

/// Versioned non-secret and secret state stored below one private directory.
pub(crate) struct PersistenceStore {
    directory: PathBuf,
    config_directory: Option<PathBuf>,
    policy: RestorePolicy,
    secret: Mutex<Option<String>>,
    status: Mutex<PersistenceStatus>,
    #[cfg(feature = "core-network")]
    pending_paths: Mutex<BTreeMap<u64, PathBuf>>,
}

impl std::fmt::Debug for PersistenceStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PersistenceStore")
            .field("directory", &self.directory)
            .field("config_directory", &self.config_directory)
            .field("policy", &self.policy)
            .field("secret", &"[redacted]")
            .field("status", &self.status())
            .finish()
    }
}

impl PersistenceStore {
    /// Opens durable state using the configured recovery policy.
    #[cfg(test)]
    pub(crate) fn open(
        directory: PathBuf,
        policy: RestorePolicy,
    ) -> Result<(Arc<Self>, Option<LoadedConfiguration>), Error> {
        Self::open_with_config_directory(directory, None, policy)
    }

    /// Opens durable state and writes nipart-compatible `applied.yml` files
    /// into the optional configuration directory.
    pub(crate) fn open_with_config_directory(
        directory: PathBuf,
        config_directory: Option<PathBuf>,
        policy: RestorePolicy,
    ) -> Result<(Arc<Self>, Option<LoadedConfiguration>), Error> {
        prepare_state_directory(&directory)?;
        if let Some(config_directory) = &config_directory {
            prepare_config_directory(config_directory)?;
        }
        prepare_state_directory(&directory.join(SECRET_DIRECTORY))?;
        #[cfg(feature = "core-network")]
        prepare_state_directory(&directory.join(PENDING_DIRECTORY))?;
        let mut status = base_status(&directory, policy);
        status.quarantined_files = existing_quarantines(&directory)?;
        let store = Arc::new(Self {
            directory,
            config_directory,
            policy,
            secret: Mutex::new(None),
            status: Mutex::new(status),
            #[cfg(feature = "core-network")]
            pending_paths: Mutex::new(BTreeMap::new()),
        });
        let loaded = store.load()?;
        if let Err(error) = store.ensure_secret_persisted() {
            if policy == RestorePolicy::FailClosed {
                return Err(error);
            }
            store.mark_recovery_error(error);
        }
        Ok((store, loaded))
    }

    /// Writes the current and last-known-good snapshots before returning
    /// success. The caller must only update in-memory committed state after
    /// this function succeeds.
    #[cfg_attr(not(feature = "core-network"), allow(dead_code))]
    pub(crate) fn commit(
        &self,
        previous: Option<&LoadedConfiguration>,
        current: &LoadedConfiguration,
    ) -> Result<(), Error> {
        if current.revision == 0 {
            return Err(state_error(
                "a committed configuration must have a non-zero revision",
            ));
        }
        current.desired.validate()?;
        let applied_backup = self.capture_applied_files()?;
        if let Err(error) = self.write_applied_configuration(previous, current)
        {
            return Err(self.restore_applied_after_error(
                applied_backup.as_ref(),
                error,
                "write applied configuration",
            ));
        }

        let result = (|| -> Result<(), Error> {
            let secret = self.secret_material()?;
            let mut current = current.clone();
            current.secret_file = write_secret_snapshot(
                &self.directory,
                "current",
                &secret,
                |_| Ok(()),
            )?;
            let mut previous_snapshot = previous.cloned();
            if let Some(previous) = previous_snapshot.as_mut() {
                previous.secret_file = write_secret_snapshot(
                    &self.directory,
                    "last-good",
                    &secret,
                    |_| Ok(()),
                )?;
                write_configuration_snapshot(
                    &self.directory,
                    LAST_GOOD_CONFIG_FILE,
                    previous,
                    |_| Ok(()),
                )?;
            }
            if let Err(error) = write_configuration_snapshot(
                &self.directory,
                CURRENT_CONFIG_FILE,
                &current,
                current_commit_checkpoint,
            ) {
                let restored =
                    if let Some(previous) = previous_snapshot.as_ref() {
                        write_configuration_snapshot(
                            &self.directory,
                            CURRENT_CONFIG_FILE,
                            previous,
                            |_| Ok(()),
                        )
                    } else {
                        remove_file_and_sync(
                            &self.directory.join(CURRENT_CONFIG_FILE),
                            &self.directory,
                        )
                    };
                if let Err(restore_error) = restored {
                    return Err(Error::new(
                        ErrorCode::StateCorrupt,
                        "configuration commit failed and the previous durable \
                         snapshot could not be restored",
                        Retryability::AfterExternalChange,
                    )
                    .with_cause(ErrorCause::new(format!(
                        "commit error: {error}; restore error: {restore_error}"
                    ))));
                }
                return Err(error);
            }
            Ok(())
        })();

        if let Err(error) = result {
            return match self.restore_applied_files(applied_backup.as_ref()) {
                Ok(()) => Err(error),
                Err(restore_error) => Err(Error::new(
                    ErrorCode::StateCorrupt,
                    "configuration commit failed and the previous applied \
                     files could not be restored",
                    Retryability::AfterExternalChange,
                )
                .with_cause(ErrorCause::new(format!(
                    "commit error: {error}; applied restore error: \
                     {restore_error}"
                )))),
            };
        }

        let mut status = self.status();
        status.source = PersistenceSource::Primary;
        status.state = PersistenceState::Loaded;
        status.error = None;
        *self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = status;
        Ok(())
    }

    fn capture_applied_files(
        &self,
    ) -> Result<Option<AppliedFileBackup>, Error> {
        let Some(directory) = &self.config_directory else {
            return Ok(None);
        };
        let mut files = Vec::new();
        for name in [
            APPLIED_CONFIG_FILE,
            APPLIED_SECRETS_FILE,
            APPLIED_LAST_GOOD_CONFIG_FILE,
            APPLIED_LAST_GOOD_SECRETS_FILE,
        ] {
            let path = directory.join(name);
            let bytes = match fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    if !metadata.file_type().is_file()
                        || metadata.len() > MAX_STATE_FILE_BYTES
                    {
                        return Err(state_error(format!(
                            "applied state path {} is not a bounded regular \
                             file",
                            path.display()
                        )));
                    }
                    Some(fs::read(&path).map_err(|error| {
                        Error::from_io(
                            format!("read applied state {}", path.display()),
                            &error,
                        )
                    })?)
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(Error::from_io(
                        format!("inspect applied state {}", path.display()),
                        &error,
                    ));
                }
            };
            files.push((path, bytes));
        }
        Ok(Some(files))
    }

    fn restore_applied_files(
        &self,
        backup: Option<&AppliedFileBackup>,
    ) -> Result<(), Error> {
        let Some(files) = backup else {
            return Ok(());
        };
        for (path, bytes) in files {
            if let Some(bytes) = bytes {
                write_public_file(path, bytes, applied_file_mode(path))?;
            } else if let Some(parent) = path.parent() {
                remove_file_and_sync(path, parent)?;
            }
        }
        Ok(())
    }

    fn restore_applied_after_error(
        &self,
        backup: Option<&AppliedFileBackup>,
        error: Error,
        operation: &str,
    ) -> Error {
        match self.restore_applied_files(backup) {
            Ok(()) => error,
            Err(restore_error) => Error::new(
                ErrorCode::StateCorrupt,
                format!(
                    "{operation} failed and its previous files could not be \
                     restored"
                ),
                Retryability::AfterExternalChange,
            )
            .with_cause(ErrorCause::new(format!(
                "commit error: {error}; applied restore error: {restore_error}"
            ))),
        }
    }

    fn write_applied_configuration(
        &self,
        previous: Option<&LoadedConfiguration>,
        current: &LoadedConfiguration,
    ) -> Result<(), Error> {
        let Some(directory) = &self.config_directory else {
            return Ok(());
        };
        write_applied_pair(
            &directory.join(APPLIED_CONFIG_FILE),
            &directory.join(APPLIED_SECRETS_FILE),
            &current.desired,
        )?;
        if let Some(previous) = previous {
            write_applied_pair(
                &directory.join(APPLIED_LAST_GOOD_CONFIG_FILE),
                &directory.join(APPLIED_LAST_GOOD_SECRETS_FILE),
                &previous.desired,
            )?;
        }
        Ok(())
    }

    /// Persists transaction intent before any kernel mutation.
    #[cfg(feature = "core-network")]
    pub(crate) fn begin_transaction(
        &self,
        id: u64,
        base_revision: u64,
        target: &NetworkState,
    ) -> Result<(), Error> {
        if id == 0 {
            return Err(Error::new(
                ErrorCode::Internal,
                "transaction ID zero is reserved",
                Retryability::Never,
            ));
        }
        target.validate()?;
        let pending = PendingTransactionSnapshot {
            format_version: STATE_FORMAT_VERSION,
            transaction_id: id,
            base_revision,
            target: target.clone(),
        };
        let bytes = yaml_bytes(&pending, "pending transaction")?;
        let path = self.unique_pending_path(id);
        write_atomic(&path, &bytes, &mut |_| Ok(()))?;
        self.pending_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, path);
        Ok(())
    }

    /// Removes transaction intent after commit or successful compensation.
    #[cfg(feature = "core-network")]
    pub(crate) fn finish_transaction(&self, id: u64) -> Result<(), Error> {
        let path = self
            .pending_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id)
            .unwrap_or_else(|| self.pending_path(id));
        self.finish_transaction_path(&path)
    }

    /// Removes one recovered transaction after compensation.
    #[cfg(feature = "core-network")]
    pub(crate) fn finish_recovered_transaction(
        &self,
        transaction: &PendingTransaction,
    ) -> Result<(), Error> {
        self.finish_transaction_path(&transaction.path)
    }

    #[cfg(feature = "core-network")]
    fn finish_transaction_path(&self, path: &Path) -> Result<(), Error> {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Error::from_io(
                    format!("remove pending transaction {}", path.display()),
                    &error,
                ));
            }
        }
        sync_directory(&self.directory.join(PENDING_DIRECTORY))
    }

    /// Returns valid pending transactions and quarantines invalid journals.
    #[cfg(feature = "core-network")]
    pub(crate) fn pending_transactions(
        &self,
    ) -> Result<Vec<PendingTransaction>, Error> {
        let directory = self.directory.join(PENDING_DIRECTORY);
        let mut entries = fs::read_dir(&directory)
            .map_err(|error| {
                Error::from_io(
                    format!("read pending directory {}", directory.display()),
                    &error,
                )
            })?
            .map(|entry| {
                entry.map(|entry| entry.path()).map_err(|error| {
                    Error::from_io(
                        format!(
                            "read pending directory {}",
                            directory.display()
                        ),
                        &error,
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        entries.sort();

        let mut pending = Vec::new();
        let mut first_error = None;
        for path in entries {
            let result = read_yaml_file::<PendingTransactionSnapshot>(&path)
                .and_then(validate_pending_transaction)
                .and_then(|mut transaction| {
                    transaction.path = path.clone();
                    let expected = self.pending_path(transaction.id);
                    let alternate = path.file_name().is_some_and(|name| {
                        name.to_string_lossy().starts_with(&format!(
                            "transaction-{}-",
                            transaction.id
                        )) && name.to_string_lossy().ends_with(".yml")
                    });
                    if expected == path || alternate {
                        Ok(transaction)
                    } else {
                        Err(state_error(format!(
                            "pending transaction {} does not match its file \
                             name",
                            transaction.id
                        )))
                    }
                });
            match result {
                Ok(transaction) => pending.push(transaction),
                Err(error) => {
                    let _ = quarantine_file(&self.directory, &path)?;
                    if self.policy == RestorePolicy::FailClosed {
                        return Err(error);
                    }
                    first_error.get_or_insert(error);
                }
            }
        }
        if let Some(error) = first_error {
            self.mark_recovery_error(error);
        }
        Ok(pending)
    }

    /// Returns the configured startup recovery policy.
    #[cfg(feature = "core-network")]
    pub(crate) fn policy(&self) -> RestorePolicy {
        self.policy
    }

    /// Marks recovery as degraded without exposing secret material.
    pub(crate) fn mark_recovery_error(&self, error: Error) {
        let mut status = self.status();
        status.state = PersistenceState::Degraded;
        status.error = Some(error);
        *self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = status;
    }

    /// Returns the current persistence health without secret material.
    pub(crate) fn status(&self) -> PersistenceStatus {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Loads saved DHCPv4 leases, quarantining an invalid snapshot.
    #[cfg(feature = "core-network")]
    pub(crate) fn load_dhcp4_leases(&self) -> Result<Vec<DhcpLease4>, Error> {
        let path = self.directory.join(DHCP_LEASES_FILE);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(error) => {
                return Err(Error::from_io(
                    format!("inspect DHCPv4 lease snapshot {}", path.display()),
                    &error,
                ));
            }
        }
        let result = read_yaml_file::<DhcpLeaseSnapshot>(&path)
            .and_then(validate_dhcp_lease_snapshot);
        match result {
            Ok(leases) => Ok(leases),
            Err(error) => {
                let _ = quarantine_file(&self.directory, &path)?;
                if self.policy == RestorePolicy::FailClosed {
                    return Err(error);
                }
                self.mark_recovery_error(error);
                Ok(Vec::new())
            }
        }
    }

    /// Atomically replaces the persisted DHCPv4 lease set.
    #[cfg(feature = "core-network")]
    pub(crate) fn commit_dhcp4_leases(
        &self,
        leases: &[DhcpLease4],
    ) -> Result<(), Error> {
        validate_dhcp_leases(leases)?;
        let snapshot = DhcpLeaseSnapshot {
            format_version: STATE_FORMAT_VERSION,
            leases: leases.to_vec(),
        };
        let bytes = yaml_bytes(&snapshot, "DHCPv4 leases")?;
        write_atomic(
            &self.directory.join(DHCP_LEASES_FILE),
            &bytes,
            &mut |_| Ok(()),
        )
    }

    /// Loads saved DHCPv6 leases, quarantining an invalid snapshot.
    #[cfg(feature = "core-network")]
    pub(crate) fn load_dhcp6_leases(&self) -> Result<Vec<DhcpLease6>, Error> {
        let path = self.directory.join(DHCP6_LEASES_FILE);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(error) => {
                return Err(Error::from_io(
                    format!("inspect DHCPv6 lease snapshot {}", path.display()),
                    &error,
                ));
            }
        }
        let result = read_yaml_file::<Dhcp6LeaseSnapshot>(&path)
            .and_then(validate_dhcp6_lease_snapshot);
        match result {
            Ok(leases) => Ok(leases),
            Err(error) => {
                let _ = quarantine_file(&self.directory, &path)?;
                if self.policy == RestorePolicy::FailClosed {
                    return Err(error);
                }
                self.mark_recovery_error(error);
                Ok(Vec::new())
            }
        }
    }

    /// Atomically replaces the persisted DHCPv6 lease set.
    #[cfg(feature = "core-network")]
    pub(crate) fn commit_dhcp6_leases(
        &self,
        leases: &[DhcpLease6],
    ) -> Result<(), Error> {
        validate_dhcp6_leases(leases)?;
        let snapshot = Dhcp6LeaseSnapshot {
            format_version: STATE_FORMAT_VERSION,
            leases: leases.to_vec(),
        };
        let bytes = yaml_bytes(&snapshot, "DHCPv6 leases")?;
        write_atomic(
            &self.directory.join(DHCP6_LEASES_FILE),
            &bytes,
            &mut |_| Ok(()),
        )
    }

    /// Returns the secret sentinel used by the authorized status path.
    pub(crate) fn secret_material(&self) -> Result<String, Error> {
        let mut secret = self
            .secret
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(value) = secret.as_ref() {
            return Ok(value.clone());
        }
        let value = generate_secret()?;
        *secret = Some(value.clone());
        Ok(value)
    }

    fn ensure_secret_persisted(&self) -> Result<(), Error> {
        let mut secret = self
            .secret
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if secret.is_some() {
            return Ok(());
        }
        if let Some(value) = self.load_existing_secret()? {
            *secret = Some(value);
            return Ok(());
        }
        let value = generate_secret()?;
        write_secret_snapshot(&self.directory, "current", &value, |_| Ok(()))?;
        *secret = Some(value);
        Ok(())
    }

    fn load_existing_secret(&self) -> Result<Option<String>, Error> {
        let directory = self.directory.join(SECRET_DIRECTORY);
        let mut paths = fs::read_dir(&directory)
            .map_err(|error| {
                Error::from_io(
                    format!("read secret directory {}", directory.display()),
                    &error,
                )
            })?
            .map(|entry| {
                entry.map(|entry| entry.path()).map_err(|error| {
                    Error::from_io(
                        format!(
                            "read secret directory {}",
                            directory.display()
                        ),
                        &error,
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        paths.retain(|path| {
            path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                name.starts_with("control-plane-current-")
                    && name.ends_with(".yml")
            })
        });
        paths.sort();
        match paths.as_slice() {
            [] => Ok(None),
            [path] => match read_secret_snapshot(path) {
                Ok(secret) => Ok(Some(secret.control_plane_secret)),
                Err(error) => {
                    let _ = quarantine_file(&self.directory, path)?;
                    if self.policy == RestorePolicy::FailClosed {
                        return Err(error);
                    }
                    self.mark_recovery_error(error);
                    Ok(None)
                }
            },
            _ => Err(state_error(format!(
                "secret directory {} contains multiple current secret files",
                directory.display()
            ))),
        }
    }

    fn load(&self) -> Result<Option<LoadedConfiguration>, Error> {
        if let Some(loaded) = self.load_applied()? {
            return Ok(Some(loaded));
        }
        let primary = self.load_pair(CURRENT_CONFIG_FILE, true)?;
        if let Some(loaded) = primary {
            self.set_loaded_status(
                PersistenceSource::Primary,
                PersistenceState::Loaded,
                false,
                None,
            );
            return Ok(Some(loaded));
        }

        let primary_error =
            self.status().error.clone().unwrap_or_else(|| {
                state_error("current snapshot is unavailable")
            });
        if self.policy == RestorePolicy::FailClosed {
            return Err(primary_error);
        }

        let last_good = self.load_pair(LAST_GOOD_CONFIG_FILE, false)?;
        let Some(loaded) = last_good else {
            let quarantined = self.status().quarantined_files;
            let degraded = !quarantined.is_empty();
            self.set_loaded_status(
                PersistenceSource::None,
                if degraded {
                    PersistenceState::Degraded
                } else {
                    PersistenceState::NoState
                },
                degraded,
                degraded.then_some(Box::new(primary_error)),
            );
            return Ok(None);
        };

        let promotion_error = write_configuration_snapshot(
            &self.directory,
            CURRENT_CONFIG_FILE,
            &loaded,
            |_| Ok(()),
        )
        .err();
        let recovery_error =
            promotion_error.map_or(primary_error.clone(), |error| {
                Error::new(
                    primary_error.code(),
                    primary_error.message(),
                    primary_error.retryability(),
                )
                .with_cause(ErrorCause::new(format!(
                    "last-known-good recovery succeeded, but promotion \
                     failed: {error}"
                )))
            });
        self.set_loaded_status(
            PersistenceSource::LastKnownGood,
            PersistenceState::Recovered,
            true,
            Some(Box::new(recovery_error)),
        );
        Ok(Some(loaded))
    }

    fn load_applied(&self) -> Result<Option<LoadedConfiguration>, Error> {
        let Some(directory) = &self.config_directory else {
            return Ok(None);
        };
        let primary_path = directory.join(APPLIED_CONFIG_FILE);
        match fs::symlink_metadata(&primary_path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => {
                return Err(Error::from_io(
                    format!(
                        "inspect applied configuration {}",
                        primary_path.display()
                    ),
                    &error,
                ));
            }
        }

        let (revision, revision_error) =
            match self.wrapper_revision(CURRENT_CONFIG_FILE) {
                Ok(Some(revision)) => (revision, None),
                Ok(None) => (0, None),
                Err(error) if self.policy == RestorePolicy::FailClosed => {
                    return Err(error);
                }
                Err(error) => (0, Some(error)),
            };

        match read_applied_pair(
            directory,
            APPLIED_CONFIG_FILE,
            APPLIED_SECRETS_FILE,
        ) {
            Ok(Some(desired)) => {
                let loaded = LoadedConfiguration::new(revision, desired);
                self.set_loaded_status(
                    PersistenceSource::Primary,
                    PersistenceState::Loaded,
                    revision_error.is_some(),
                    revision_error.map(Box::new),
                );
                Ok(Some(loaded))
            }
            Ok(None) => Ok(None),
            Err(primary_error) => {
                if self.policy == RestorePolicy::FailClosed {
                    return Err(primary_error);
                }
                let recovery = read_applied_pair(
                    directory,
                    APPLIED_LAST_GOOD_CONFIG_FILE,
                    APPLIED_LAST_GOOD_SECRETS_FILE,
                );
                match recovery {
                    Ok(Some(desired)) => {
                        let revision = self
                            .wrapper_revision(LAST_GOOD_CONFIG_FILE)
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| revision.saturating_sub(1));
                        let promotion_error =
                            self.promote_applied_last_good(directory).err();
                        let error =
                            promotion_error.map_or(
                                primary_error.clone(),
                                |promotion_error| {
                                    Error::new(
                                        primary_error.code(),
                                        primary_error.message(),
                                        primary_error.retryability(),
                                    )
                                    .with_cause(ErrorCause::new(format!(
                                        "last-known-good applied state \
                                         recovered, but promotion failed: \
                                         {promotion_error}"
                                    )))
                                },
                            );
                        let loaded =
                            LoadedConfiguration::new(revision, desired);
                        self.set_loaded_status(
                            PersistenceSource::LastKnownGood,
                            PersistenceState::Recovered,
                            true,
                            Some(Box::new(error)),
                        );
                        Ok(Some(loaded))
                    }
                    Ok(None) => {
                        self.set_loaded_status(
                            PersistenceSource::None,
                            PersistenceState::Degraded,
                            true,
                            Some(Box::new(primary_error)),
                        );
                        Ok(None)
                    }
                    Err(last_good_error) => {
                        self.set_loaded_status(
                            PersistenceSource::None,
                            PersistenceState::Degraded,
                            true,
                            Some(Box::new(
                                Error::new(
                                    primary_error.code(),
                                    primary_error.message(),
                                    primary_error.retryability(),
                                )
                                .with_cause(
                                    ErrorCause::new(format!(
                                        "last-known-good applied state error: \
                                         {last_good_error}"
                                    )),
                                ),
                            )),
                        );
                        Ok(None)
                    }
                }
            }
        }
    }

    fn wrapper_revision(
        &self,
        configuration_name: &str,
    ) -> Result<Option<u64>, Error> {
        let path = self.directory.join(configuration_name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => {
                return Err(Error::from_io(
                    format!(
                        "inspect configuration metadata {}",
                        path.display()
                    ),
                    &error,
                ));
            }
        }
        let snapshot: ConfigurationSnapshot = read_yaml_file(&path)?;
        Ok(Some(snapshot.revision))
    }

    fn promote_applied_last_good(&self, directory: &Path) -> Result<(), Error> {
        let configuration = fs::read(
            directory.join(APPLIED_LAST_GOOD_CONFIG_FILE),
        )
        .map_err(|error| {
            Error::from_io("read last-good applied configuration", &error)
        })?;
        let config_path = directory.join(APPLIED_CONFIG_FILE);
        write_public_file(&config_path, &configuration, 0o644)?;
        let secrets_path = directory.join(APPLIED_LAST_GOOD_SECRETS_FILE);
        match fs::read(&secrets_path) {
            Ok(secrets) => write_public_file(
                &directory.join(APPLIED_SECRETS_FILE),
                &secrets,
                0o600,
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let target = directory.join(APPLIED_SECRETS_FILE);
                match remove_file_and_sync(&target, directory) {
                    Ok(()) => Ok(()),
                    Err(error) => Err(error),
                }
            }
            Err(error) => {
                Err(Error::from_io("read last-good applied secrets", &error))
            }
        }
    }

    #[cfg(feature = "core-network")]
    fn pending_path(&self, id: u64) -> PathBuf {
        self.directory
            .join(PENDING_DIRECTORY)
            .join(format!("transaction-{id}.yml"))
    }

    #[cfg(feature = "core-network")]
    fn unique_pending_path(&self, id: u64) -> PathBuf {
        let base = self.pending_path(id);
        if fs::symlink_metadata(&base).is_err() {
            return base;
        }
        loop {
            let sequence =
                TEMPORARY_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = self
                .directory
                .join(PENDING_DIRECTORY)
                .join(format!("transaction-{id}-{sequence}.yml"));
            if fs::symlink_metadata(&candidate).is_err() {
                return candidate;
            }
        }
    }

    fn load_pair(
        &self,
        configuration_name: &str,
        current: bool,
    ) -> Result<Option<LoadedConfiguration>, Error> {
        let configuration_path = self.directory.join(configuration_name);
        match fs::symlink_metadata(&configuration_path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if current && self.policy == RestorePolicy::FailClosed {
                    return Err(Error::new(
                        ErrorCode::DependencyUnavailable,
                        format!(
                            "fail-closed restore policy requires durable \
                             state in {}",
                            self.directory.display()
                        ),
                        Retryability::Never,
                    )
                    .with_context(
                        ErrorContext::default()
                            .with_operation("restore_configuration")
                            .with_resource_id(
                                self.directory.display().to_string(),
                            ),
                    ));
                }
                return Ok(None);
            }
            Err(error) => {
                return Err(Error::new(
                    ErrorCode::Io,
                    format!(
                        "inspect persisted configuration {}: {error}",
                        configuration_path.display()
                    ),
                    Retryability::AfterExternalChange,
                ));
            }
        }

        let mut referenced_secret = None;
        let mut loaded_secret = None;
        let result: Result<LoadedConfiguration, Error> = (|| {
            let configuration: ConfigurationSnapshot =
                read_yaml_file(&configuration_path)?;
            let secret_path = resolve_secret_path(
                &self.directory,
                &configuration.secret_file,
            )?;
            referenced_secret = Some(secret_path.clone());
            let secret = read_secret_snapshot(&secret_path)?;
            validate_snapshots(&configuration, &secret)?;
            loaded_secret = Some(secret.control_plane_secret);
            Ok(LoadedConfiguration {
                revision: configuration.revision,
                desired: configuration.desired,
                secret_file: configuration.secret_file,
            })
        })();

        let error = match result {
            Ok(loaded) => {
                *self
                    .secret
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    loaded_secret;
                return Ok(Some(loaded));
            }
            Err(error) => error,
        };
        let mut quarantined = self.status().quarantined_files;
        let paths = std::iter::once(&configuration_path)
            .chain(referenced_secret.iter());
        for path in paths {
            if let Some(path) = quarantine_file(&self.directory, path)? {
                quarantined.push(path);
            }
        }
        let mut status = self.status();
        status.quarantined_files = quarantined;
        status.error = Some(error.clone());
        *self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = status;
        Ok(None)
    }

    fn set_loaded_status(
        &self,
        source: PersistenceSource,
        state: PersistenceState,
        degraded: bool,
        error: Option<Box<Error>>,
    ) {
        let mut status = self.status();
        status.source = source;
        status.state = state;
        status.error = error.map(|error| *error);
        if degraded && status.state != PersistenceState::Degraded {
            status.state = PersistenceState::Degraded;
        }
        *self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = status;
    }
}

#[cfg(test)]
fn current_commit_checkpoint(stage: AtomicWriteStage) -> io::Result<()> {
    if stage == AtomicWriteStage::Renamed
        && FAIL_CURRENT_WRITE_AFTER_RENAME.with(|fail| fail.replace(false))
    {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "simulated failure after current snapshot rename",
        ));
    }
    Ok(())
}

#[cfg(not(test))]
fn current_commit_checkpoint(_stage: AtomicWriteStage) -> io::Result<()> {
    Ok(())
}

fn base_status(directory: &Path, policy: RestorePolicy) -> PersistenceStatus {
    PersistenceStatus {
        state_directory: directory.display().to_string(),
        policy,
        source: PersistenceSource::None,
        state: PersistenceState::NoState,
        quarantined_files: Vec::new(),
        error: None,
        boot_activations: Vec::new(),
    }
}

fn existing_quarantines(directory: &Path) -> Result<Vec<String>, Error> {
    let quarantine = directory.join(QUARANTINE_DIRECTORY);
    let metadata = match fs::symlink_metadata(&quarantine) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => {
            return Err(Error::from_io(
                format!(
                    "inspect quarantine directory {}",
                    quarantine.display()
                ),
                &error,
            ));
        }
    };
    if !metadata.file_type().is_dir() {
        return Err(state_error(format!(
            "quarantine path {} is not a directory",
            quarantine.display()
        )));
    }
    validate_private_directory(&quarantine)?;
    let mut found = Vec::new();
    for entry in fs::read_dir(&quarantine).map_err(|error| {
        Error::from_io(
            format!("read quarantine directory {}", quarantine.display()),
            &error,
        )
    })? {
        let entry = entry.map_err(|error| {
            Error::from_io(
                format!("read quarantine directory {}", quarantine.display()),
                &error,
            )
        })?;
        found.push(format!(
            "{QUARANTINE_DIRECTORY}/{}",
            entry.file_name().to_string_lossy()
        ));
    }
    found.sort();
    Ok(found)
}

fn prepare_state_directory(path: &Path) -> Result<(), Error> {
    let existed = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => true,
        Ok(_) => {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                format!("state path {} is not a directory", path.display()),
                Retryability::Never,
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect state directory {}", path.display()),
                &error,
            ));
        }
    };
    if !existed {
        fs::create_dir_all(path).map_err(|error| {
            Error::from_io(
                format!("create state directory {}", path.display()),
                &error,
            )
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                Error::from_io(
                    format!(
                        "set state directory permissions {}",
                        path.display()
                    ),
                    &error,
                )
            },
        )?;
    }
    validate_private_directory(path)
}

fn validate_private_directory(path: &Path) -> Result<(), Error> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Error::from_io(format!("inspect state path {}", path.display()), &error)
    })?;
    let unsafe_mode = metadata.permissions().mode() & 0o077 != 0;
    if !metadata.file_type().is_dir()
        || metadata.uid() != effective_uid()
        || unsafe_mode
    {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "state directory {} must be a non-symlink directory owned by \
                 effective UID {} with no group or other permissions",
                path.display(),
                effective_uid()
            ),
            Retryability::Never,
        )
        .with_context(
            ErrorContext::default()
                .with_operation("validate_state_directory")
                .with_resource_id(path.display().to_string()),
        ));
    }
    Ok(())
}

fn prepare_config_directory(path: &Path) -> Result<(), Error> {
    let existed = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => true,
        Ok(_) => {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                format!(
                    "configuration path {} is not a directory",
                    path.display()
                ),
                Retryability::Never,
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect configuration directory {}", path.display()),
                &error,
            ));
        }
    };
    if !existed {
        fs::create_dir_all(path).map_err(|error| {
            Error::from_io(
                format!("create configuration directory {}", path.display()),
                &error,
            )
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(
            |error| {
                Error::from_io(
                    format!(
                        "set configuration directory permissions {}",
                        path.display()
                    ),
                    &error,
                )
            },
        )?;
        return Ok(());
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Error::from_io(
            format!("inspect configuration directory {}", path.display()),
            &error,
        )
    })?;
    if metadata.uid() != effective_uid()
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "configuration directory {} must be owned by UID {} and not \
                 writable by group or other users",
                path.display(),
                effective_uid()
            ),
            Retryability::Never,
        ));
    }
    Ok(())
}

fn write_public_file(
    path: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<(), Error> {
    write_atomic(path, contents, &mut |_| Ok(()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(
        |error| {
            Error::from_io(
                format!("set applied state permissions {}", path.display()),
                &error,
            )
        },
    )?;
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|error| {
            Error::from_io(
                format!("fsync applied state {}", path.display()),
                &error,
            )
        })
}

fn applied_file_mode(path: &Path) -> u32 {
    if path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with(".secrets.yml"))
    {
        0o600
    } else {
        0o644
    }
}

fn write_applied_pair(
    config_path: &Path,
    secrets_path: &Path,
    desired: &NetworkState,
) -> Result<(), Error> {
    let mut state = NipartNetworkState::from_network_state(desired);
    let secrets = state.extract_secrets();
    let state = yaml_bytes(&state, "applied configuration")?;
    let secrets = yaml_bytes(&secrets, "applied secrets")?;
    write_public_file(config_path, &state, 0o644)?;
    write_public_file(secrets_path, &secrets, 0o600)
}

fn read_applied_pair(
    directory: &Path,
    config_name: &str,
    secrets_name: &str,
) -> Result<Option<NetworkState>, Error> {
    let config_path = directory.join(config_name);
    match fs::symlink_metadata(&config_path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(Error::from_io(
                format!(
                    "inspect applied configuration {}",
                    config_path.display()
                ),
                &error,
            ));
        }
    }
    let mut state = read_public_yaml_file::<NipartNetworkState>(&config_path)?;
    let secrets_path = directory.join(secrets_name);
    match fs::symlink_metadata(&secrets_path) {
        Ok(_) => {
            let secrets =
                read_public_yaml_file::<NipartNetworkState>(&secrets_path)?;
            state.merge_secrets(&secrets).map_err(|error| {
                state_error(format!(
                    "applied secrets {} do not match {}: {error}",
                    secrets_path.display(),
                    config_path.display()
                ))
            })?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect applied secrets {}", secrets_path.display()),
                &error,
            ));
        }
    }
    let desired = state.to_network_state(None)?;
    desired.validate()?;
    Ok(Some(desired))
}

fn read_public_yaml_file<T>(path: &Path) -> Result<T, Error>
where
    T: for<'de> Deserialize<'de>,
{
    validate_public_file(path)?;
    let bytes = fs::read(path).map_err(|error| {
        Error::from_io(format!("read applied state {}", path.display()), &error)
    })?;
    zyri_ipc::from_yaml(&bytes).map_err(|error| {
        state_error(format!(
            "applied state {} is not valid YAML: {error}",
            path.display()
        ))
    })
}

fn validate_public_file(path: &Path) -> Result<(), Error> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Error::from_io(
            format!("inspect applied state {}", path.display()),
            &error,
        )
    })?;
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid()
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(state_error(format!(
            "applied state {} must be a regular file owned by effective UID \
             {} and not writable by group or other users",
            path.display(),
            effective_uid()
        )));
    }
    if metadata.len() > MAX_STATE_FILE_BYTES {
        return Err(state_error(format!(
            "applied state {} exceeds the {MAX_STATE_FILE_BYTES}-byte limit",
            path.display()
        )));
    }
    Ok(())
}

fn validate_snapshots(
    configuration: &ConfigurationSnapshot,
    secret: &SecretSnapshot,
) -> Result<(), Error> {
    if configuration.format_version != STATE_FORMAT_VERSION {
        return Err(state_error(format!(
            "configuration snapshot format {} is unsupported; expected {}",
            configuration.format_version, STATE_FORMAT_VERSION
        )));
    }
    if secret.format_version != STATE_FORMAT_VERSION {
        return Err(state_error(format!(
            "secret snapshot format {} is unsupported; expected {}",
            secret.format_version, STATE_FORMAT_VERSION
        )));
    }
    if configuration.revision == 0 {
        return Err(state_error(
            "configuration snapshot revision must be greater than zero",
        ));
    }
    if secret.control_plane_secret.is_empty()
        || secret.control_plane_secret.len() > 4096
        || secret.control_plane_secret.chars().any(char::is_control)
    {
        return Err(state_error("secret snapshot contains invalid material"));
    }
    configuration.desired.validate()
}

#[cfg(feature = "core-network")]
fn validate_pending_transaction(
    pending: PendingTransactionSnapshot,
) -> Result<PendingTransaction, Error> {
    if pending.format_version != STATE_FORMAT_VERSION {
        return Err(state_error(format!(
            "pending transaction format {} is unsupported; expected {}",
            pending.format_version, STATE_FORMAT_VERSION
        )));
    }
    if pending.transaction_id == 0 {
        return Err(state_error(
            "pending transaction ID must be greater than zero",
        ));
    }
    pending.target.validate()?;
    Ok(PendingTransaction {
        id: pending.transaction_id,
        base_revision: pending.base_revision,
        target: pending.target,
        path: PathBuf::new(),
    })
}

#[cfg(feature = "core-network")]
fn validate_dhcp_lease_snapshot(
    snapshot: DhcpLeaseSnapshot,
) -> Result<Vec<DhcpLease4>, Error> {
    if snapshot.format_version != STATE_FORMAT_VERSION {
        return Err(state_error(format!(
            "DHCPv4 lease snapshot format {} is unsupported; expected {}",
            snapshot.format_version, STATE_FORMAT_VERSION
        )));
    }
    validate_dhcp_leases(&snapshot.leases)?;
    Ok(snapshot.leases)
}

#[cfg(feature = "core-network")]
fn validate_dhcp_leases(leases: &[DhcpLease4]) -> Result<(), Error> {
    if leases.len() > 128 {
        return Err(state_error(
            "DHCPv4 lease snapshot contains more than 128 leases",
        ));
    }
    let mut profiles = std::collections::HashSet::new();
    for lease in leases {
        lease.validate()?;
        if !profiles.insert(lease.profile.as_str()) {
            return Err(state_error(format!(
                "DHCPv4 lease snapshot contains duplicate profile {:?}",
                lease.profile
            )));
        }
    }
    Ok(())
}

#[cfg(feature = "core-network")]
fn validate_dhcp6_lease_snapshot(
    snapshot: Dhcp6LeaseSnapshot,
) -> Result<Vec<DhcpLease6>, Error> {
    if snapshot.format_version != STATE_FORMAT_VERSION {
        return Err(state_error(format!(
            "DHCPv6 lease snapshot format {} is unsupported; expected {}",
            snapshot.format_version, STATE_FORMAT_VERSION
        )));
    }
    validate_dhcp6_leases(&snapshot.leases)?;
    Ok(snapshot.leases)
}

#[cfg(feature = "core-network")]
fn validate_dhcp6_leases(leases: &[DhcpLease6]) -> Result<(), Error> {
    if leases.len() > 128 {
        return Err(state_error(
            "DHCPv6 lease snapshot contains more than 128 leases",
        ));
    }
    let mut profiles = std::collections::HashSet::new();
    for lease in leases {
        lease.validate()?;
        if !profiles.insert(lease.profile.as_str()) {
            return Err(state_error(format!(
                "DHCPv6 lease snapshot contains duplicate profile {:?}",
                lease.profile
            )));
        }
    }
    Ok(())
}

fn read_yaml_file<T>(path: &Path) -> Result<T, Error>
where
    T: for<'de> Deserialize<'de>,
{
    validate_private_file(path)?;
    let bytes = fs::read(path).map_err(|error| {
        Error::from_io(format!("read state file {}", path.display()), &error)
    })?;
    zyri_ipc::from_yaml(&bytes).map_err(|error| {
        state_error(format!(
            "state file {} is not valid YAML: {error}",
            path.display()
        ))
    })
}

fn yaml_bytes<T: Serialize>(value: &T, what: &str) -> Result<Vec<u8>, Error> {
    zyri_ipc::to_yaml(value)
        .map(String::into_bytes)
        .map_err(|error| state_error(format!("serialize {what}: {error}")))
}

fn read_secret_snapshot(path: &Path) -> Result<SecretSnapshot, Error> {
    validate_private_file(path)?;
    let bytes = fs::read(path).map_err(|error| {
        Error::from_io(format!("read state file {}", path.display()), &error)
    })?;
    let expected_suffix = format!("-{:016x}.yml", hash(&bytes));
    if !path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with(&expected_suffix))
    {
        return Err(state_error(format!(
            "secret file {} does not match its content hash",
            path.display()
        )));
    }
    zyri_ipc::from_yaml(&bytes).map_err(|error| {
        state_error(format!(
            "state file {} is not valid YAML: {error}",
            path.display()
        ))
    })
}

fn validate_private_file(path: &Path) -> Result<(), Error> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Error::from_io(format!("inspect state file {}", path.display()), &error)
    })?;
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(state_error(format!(
            "state file {} must be a regular file owned by effective UID {} \
             without group or other permissions",
            path.display(),
            effective_uid()
        )));
    }
    if metadata.len() > MAX_STATE_FILE_BYTES {
        return Err(state_error(format!(
            "state file {} exceeds the {MAX_STATE_FILE_BYTES}-byte limit",
            path.display()
        )));
    }
    Ok(())
}

fn write_secret_snapshot<F>(
    directory: &Path,
    scope: &str,
    secret: &str,
    mut checkpoint: F,
) -> Result<String, Error>
where
    F: FnMut(AtomicWriteStage) -> io::Result<()>,
{
    let secret = SecretSnapshot {
        format_version: STATE_FORMAT_VERSION,
        control_plane_secret: secret.to_owned(),
    };
    let secret = yaml_bytes(&secret, "secret snapshot")?;
    let relative = format!(
        "{SECRET_DIRECTORY}/control-plane-{scope}-{:016x}.yml",
        hash(&secret)
    );
    write_atomic(&directory.join(&relative), &secret, &mut checkpoint)?;
    Ok(relative)
}

fn write_configuration_snapshot<F>(
    directory: &Path,
    configuration_name: &str,
    loaded: &LoadedConfiguration,
    mut checkpoint: F,
) -> Result<(), Error>
where
    F: FnMut(AtomicWriteStage) -> io::Result<()>,
{
    let _ = resolve_secret_path(directory, &loaded.secret_file)?;
    let configuration = ConfigurationSnapshot {
        format_version: STATE_FORMAT_VERSION,
        revision: loaded.revision,
        desired: loaded.desired.clone(),
        secret_file: loaded.secret_file.clone(),
    };
    let configuration = yaml_bytes(&configuration, "configuration snapshot")?;
    write_atomic(
        &directory.join(configuration_name),
        &configuration,
        &mut checkpoint,
    )
}

fn sync_directory(directory: &Path) -> Result<(), Error> {
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            Error::from_io(
                format!("fsync directory {}", directory.display()),
                &error,
            )
        })
}

fn remove_file_and_sync(path: &Path, directory: &Path) -> Result<(), Error> {
    match fs::remove_file(path) {
        Ok(()) => sync_directory(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            sync_directory(directory)
        }
        Err(error) => Err(Error::from_io(
            format!("remove state file {}", path.display()),
            &error,
        )),
    }
}

fn resolve_secret_path(
    directory: &Path,
    secret_file: &str,
) -> Result<PathBuf, Error> {
    let relative = Path::new(secret_file);
    let valid = relative.strip_prefix(SECRET_DIRECTORY).is_ok_and(|name| {
        name.components().count() == 1
            && name.extension().is_some_and(|value| value == "yml")
    });
    if !valid {
        return Err(state_error(format!(
            "configuration references invalid secret path {secret_file:?}"
        )));
    }
    Ok(directory.join(relative))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtomicWriteStage {
    BeforeTemporaryCreate,
    TemporaryCreated,
    ContentsWritten,
    FileSynced,
    BeforeRename,
    Renamed,
    BeforeDirectorySync,
    DirectorySynced,
}

fn write_atomic<F>(
    path: &Path,
    contents: &[u8],
    checkpoint: &mut F,
) -> Result<(), Error>
where
    F: FnMut(AtomicWriteStage) -> io::Result<()>,
{
    if contents.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(state_error(format!(
            "state file {} would exceed the {MAX_STATE_FILE_BYTES}-byte limit",
            path.display()
        )));
    }
    let parent = path.parent().ok_or_else(|| {
        state_error(format!("state file {} has no parent", path.display()))
    })?;
    let name = path.file_name().ok_or_else(|| {
        state_error(format!("state file {} has no file name", path.display()))
    })?;
    let sequence = TEMPORARY_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(
        ".{}.tmp-{}-{sequence}",
        name.to_string_lossy(),
        std::process::id()
    ));

    let result = (|| {
        checkpoint(AtomicWriteStage::BeforeTemporaryCreate)
            .map_err(|error| io_error("atomic state write", &error))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| {
                Error::from_io(
                    format!(
                        "create temporary state file {}",
                        temporary.display()
                    ),
                    &error,
                )
            })?;
        checkpoint(AtomicWriteStage::TemporaryCreated)
            .map_err(|error| io_error("atomic state write", &error))?;
        file.write_all(contents)
            .map_err(|error| io_error("write temporary state file", &error))?;
        file.flush()
            .map_err(|error| io_error("flush temporary state file", &error))?;
        checkpoint(AtomicWriteStage::ContentsWritten)
            .map_err(|error| io_error("atomic state write", &error))?;
        file.sync_all()
            .map_err(|error| io_error("fsync temporary state file", &error))?;
        checkpoint(AtomicWriteStage::FileSynced)
            .map_err(|error| io_error("atomic state write", &error))?;
        checkpoint(AtomicWriteStage::BeforeRename)
            .map_err(|error| io_error("atomic state write", &error))?;
        fs::rename(&temporary, path).map_err(|error| {
            io_error(
                &format!(
                    "rename temporary state file {} to {}",
                    temporary.display(),
                    path.display()
                ),
                &error,
            )
        })?;
        checkpoint(AtomicWriteStage::Renamed)
            .map_err(|error| io_error("atomic state write", &error))?;
        checkpoint(AtomicWriteStage::BeforeDirectorySync)
            .map_err(|error| io_error("atomic state write", &error))?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| io_error("fsync state directory", &error))?;
        checkpoint(AtomicWriteStage::DirectorySynced)
            .map_err(|error| io_error("atomic state write", &error))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn quarantine_file(
    state_directory: &Path,
    path: &Path,
) -> Result<Option<String>, Error> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect corrupt state {}", path.display()),
                &error,
            ));
        }
    };
    let quarantine_directory = state_directory.join(QUARANTINE_DIRECTORY);
    prepare_state_directory(&quarantine_directory)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis());
    let sequence = TEMPORARY_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map_or_else(|| "state".into(), |name| name.to_owned());
    let destination = quarantine_directory.join(format!(
        "{}.corrupt-{timestamp}-{sequence}",
        name.to_string_lossy()
    ));
    fs::rename(path, &destination).map_err(|error| {
        Error::from_io(
            format!(
                "quarantine corrupt state {} as {}",
                path.display(),
                destination.display()
            ),
            &error,
        )
    })?;
    File::open(&quarantine_directory)
        .and_then(|directory| directory.sync_all())
        .and_then(|()| {
            path.parent()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "state file has no parent directory",
                    )
                })
                .and_then(File::open)?
                .sync_all()
        })
        .map_err(|error| {
            io_error(
                &format!(
                    "fsync quarantine of {} with {} bytes",
                    metadata.len(),
                    destination.display()
                ),
                &error,
            )
        })?;
    Ok(Some(
        destination
            .strip_prefix(state_directory)
            .unwrap_or(&destination)
            .display()
            .to_string(),
    ))
}

fn generate_secret() -> Result<String, Error> {
    let mut bytes = [0_u8; SECRET_BYTES];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|error| {
            Error::from_io("read operating-system randomness", &error)
        })?;
    let mut encoded = String::with_capacity(SECRET_BYTES * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    Ok(encoded)
}

fn state_error(message: impl Into<String>) -> Error {
    Error::new(
        ErrorCode::StateCorrupt,
        message,
        Retryability::AfterExternalChange,
    )
    .with_context(ErrorContext::default().with_operation("restore_state"))
}

fn io_error(operation: &str, error: &io::Error) -> Error {
    Error::from_io(operation, error).with_cause(
        ErrorCause::new(error.to_string())
            .with_code(format!("{:?}", error.kind())),
    )
}

fn hash(bytes: &[u8]) -> u64 {
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0000_0100_0000_01b3);
    }
    value
}

fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
#[path = "unit_tests/persistence.rs"]
mod tests;

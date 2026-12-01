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
use zyri_model::{
    DesiredState, Error, ErrorCause, ErrorCode, ErrorContext, Retryability,
};
#[cfg(feature = "core-network")]
use zyri_model::{DhcpLease4, DhcpLease6};
use zyri_proto::{
    PersistenceSource, PersistenceState, PersistenceStatus, RestorePolicy,
};

const STATE_FORMAT_VERSION: u16 = 1;
const MAX_STATE_FILE_BYTES: u64 = 1024 * 1024;
const CURRENT_CONFIG_FILE: &str = "configuration.json";
const LAST_GOOD_CONFIG_FILE: &str = "configuration.last-good.json";
const SECRET_DIRECTORY: &str = "secrets";
#[cfg(feature = "core-network")]
const DHCP_LEASES_FILE: &str = "dhcp4-leases.json";
#[cfg(feature = "core-network")]
const DHCP6_LEASES_FILE: &str = "dhcp6-leases.json";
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
    pub desired: DesiredState,
    secret_file: String,
}

impl LoadedConfiguration {
    #[cfg_attr(not(feature = "core-network"), allow(dead_code))]
    pub(crate) fn new(revision: u64, desired: DesiredState) -> Self {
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
    desired: DesiredState,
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
    pub target: DesiredState,
    path: PathBuf,
}

#[cfg(feature = "core-network")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingTransactionSnapshot {
    format_version: u16,
    transaction_id: u64,
    base_revision: u64,
    target: DesiredState,
}

/// Versioned non-secret and secret state stored below one private directory.
pub(crate) struct PersistenceStore {
    directory: PathBuf,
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
            .field("policy", &self.policy)
            .field("secret", &"[redacted]")
            .field("status", &self.status())
            .finish()
    }
}

impl PersistenceStore {
    /// Opens durable state using the configured recovery policy.
    pub(crate) fn open(
        directory: PathBuf,
        policy: RestorePolicy,
    ) -> Result<(Arc<Self>, Option<LoadedConfiguration>), Error> {
        prepare_state_directory(&directory)?;
        prepare_state_directory(&directory.join(SECRET_DIRECTORY))?;
        #[cfg(feature = "core-network")]
        prepare_state_directory(&directory.join(PENDING_DIRECTORY))?;
        let mut status = base_status(&directory, policy);
        status.quarantined_files = existing_quarantines(&directory)?;
        let store = Arc::new(Self {
            directory,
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
        let secret = self.secret_material()?;
        let mut current = current.clone();
        current.secret_file =
            write_secret_snapshot(&self.directory, "current", &secret, |_| {
                Ok(())
            })?;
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
            let restored = if let Some(previous) = previous_snapshot.as_ref() {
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

    /// Persists transaction intent before any kernel mutation.
    #[cfg(feature = "core-network")]
    pub(crate) fn begin_transaction(
        &self,
        id: u64,
        base_revision: u64,
        target: &DesiredState,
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
        let bytes = serde_json::to_vec(&pending).map_err(|error| {
            state_error(format!("serialize pending transaction: {error}"))
        })?;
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
            let result = read_json_file::<PendingTransactionSnapshot>(&path)
                .and_then(validate_pending_transaction)
                .and_then(|mut transaction| {
                    transaction.path = path.clone();
                    let expected = self.pending_path(transaction.id);
                    let alternate = path.file_name().is_some_and(|name| {
                        name.to_string_lossy().starts_with(&format!(
                            "transaction-{}-",
                            transaction.id
                        )) && name.to_string_lossy().ends_with(".json")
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
        let result = read_json_file::<DhcpLeaseSnapshot>(&path)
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
        let bytes = serde_json::to_vec(&snapshot).map_err(|error| {
            state_error(format!("serialize DHCPv4 leases: {error}"))
        })?;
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
        let result = read_json_file::<Dhcp6LeaseSnapshot>(&path)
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
        let bytes = serde_json::to_vec(&snapshot).map_err(|error| {
            state_error(format!("serialize DHCPv6 leases: {error}"))
        })?;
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
                    && name.ends_with(".json")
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

    #[cfg(feature = "core-network")]
    fn pending_path(&self, id: u64) -> PathBuf {
        self.directory
            .join(PENDING_DIRECTORY)
            .join(format!("transaction-{id}.json"))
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
                .join(format!("transaction-{id}-{sequence}.json"));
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
                read_json_file(&configuration_path)?;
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

fn read_json_file<T>(path: &Path) -> Result<T, Error>
where
    T: for<'de> Deserialize<'de>,
{
    validate_private_file(path)?;
    let bytes = fs::read(path).map_err(|error| {
        Error::from_io(format!("read state file {}", path.display()), &error)
    })?;
    serde_json::from_slice(&bytes).map_err(|error| {
        state_error(format!(
            "state file {} is not valid JSON: {error}",
            path.display()
        ))
    })
}

fn read_secret_snapshot(path: &Path) -> Result<SecretSnapshot, Error> {
    validate_private_file(path)?;
    let bytes = fs::read(path).map_err(|error| {
        Error::from_io(format!("read state file {}", path.display()), &error)
    })?;
    let expected_suffix = format!("-{:016x}.json", hash(&bytes));
    if !path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with(&expected_suffix))
    {
        return Err(state_error(format!(
            "secret file {} does not match its content hash",
            path.display()
        )));
    }
    serde_json::from_slice(&bytes).map_err(|error| {
        state_error(format!(
            "state file {} is not valid JSON: {error}",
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
    let secret = serde_json::to_vec(&secret).map_err(|error| {
        state_error(format!("serialize secret snapshot: {error}"))
    })?;
    let relative = format!(
        "{SECRET_DIRECTORY}/control-plane-{scope}-{:016x}.json",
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
    let configuration =
        serde_json::to_vec(&configuration).map_err(|error| {
            state_error(format!("serialize configuration snapshot: {error}"))
        })?;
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
            && name.extension().is_some_and(|value| value == "json")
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
mod tests {
    #[cfg(feature = "core-network")]
    use std::net::{IpAddr, Ipv4Addr};
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        sync::{
            Arc, Barrier,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        thread,
    };

    use zyri_model::{DesiredState, ErrorCode};
    #[cfg(feature = "core-network")]
    use zyri_model::{
        Dhcp4Route, DhcpLease4, IpPrefix, LinkId, LinkIncarnation,
        NetworkNamespaceId,
    };
    use zyri_proto::{PersistenceSource, PersistenceState, RestorePolicy};

    #[cfg(feature = "core-network")]
    use super::DHCP_LEASES_FILE;
    use super::{
        AtomicWriteStage, CURRENT_CONFIG_FILE, LAST_GOOD_CONFIG_FILE,
        LoadedConfiguration, PersistenceStore, SECRET_DIRECTORY, write_atomic,
    };

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    fn test_directory() -> PathBuf {
        let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("zyri-m05-{}-{sequence}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create test directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("set test directory permissions");
        path
    }

    fn loaded(revision: u64) -> LoadedConfiguration {
        LoadedConfiguration::new(revision, DesiredState::empty())
    }

    fn secret_file(directory: &Path) -> PathBuf {
        let mut files = fs::read_dir(directory.join(SECRET_DIRECTORY))
            .expect("secret directory")
            .map(|entry| entry.expect("secret entry").path())
            .collect::<Vec<_>>();
        assert_eq!(files.len(), 1, "expected one immutable secret file");
        files.pop().expect("secret file")
    }

    fn open(
        path: &Path,
        policy: RestorePolicy,
    ) -> (Arc<PersistenceStore>, Option<LoadedConfiguration>) {
        PersistenceStore::open(path.to_path_buf(), policy)
            .expect("open persistence store")
    }

    #[test]
    fn valid_primary_round_trips_without_secret_in_nonsecret_file() {
        let directory = test_directory();
        let (store, state) = open(&directory, RestorePolicy::Degraded);
        assert!(state.is_none());
        store
            .commit(None, &loaded(1))
            .expect("commit first revision");
        let status = store.status();
        assert_eq!(status.source, PersistenceSource::Primary);
        assert_eq!(status.state, PersistenceState::Loaded);

        let secret = store.secret_material().expect("secret material");
        let configuration =
            fs::read(directory.join(CURRENT_CONFIG_FILE)).expect("config");
        assert!(!String::from_utf8_lossy(&configuration).contains(&secret));
        let configuration_metadata =
            fs::metadata(directory.join(CURRENT_CONFIG_FILE))
                .expect("configuration metadata");
        assert_eq!(configuration_metadata.permissions().mode() & 0o777, 0o600);
        let secret_directory = directory.join(SECRET_DIRECTORY);
        for path in [directory.as_path(), secret_directory.as_path()] {
            assert_eq!(
                fs::metadata(path)
                    .expect("directory metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        let secret_metadata =
            fs::metadata(secret_file(&directory)).expect("secret metadata");
        assert_eq!(secret_metadata.permissions().mode() & 0o777, 0o600);

        let (_, reopened) = open(&directory, RestorePolicy::Degraded);
        assert_eq!(reopened.expect("loaded state").revision, 1);
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn secret_is_durable_before_the_first_configuration_commit() {
        let directory = test_directory();
        let (first, state) = open(&directory, RestorePolicy::Degraded);
        assert!(state.is_none());
        let first_secret = first.secret_material().expect("first secret");
        assert!(secret_file(&directory).is_file());
        drop(first);

        let (second, _) = open(&directory, RestorePolicy::Degraded);
        assert_eq!(
            second.secret_material().expect("second secret"),
            first_secret
        );
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn corrupt_primary_recovers_last_good_and_quarantines_bytes() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store.commit(None, &loaded(1)).expect("commit first");
        store
            .commit(Some(&loaded(1)), &loaded(2))
            .expect("commit second");
        let corrupt = b"{not-json";
        fs::write(directory.join(CURRENT_CONFIG_FILE), corrupt)
            .expect("corrupt primary");

        let (reopened, state) = open(&directory, RestorePolicy::Degraded);
        assert_eq!(state.expect("last good state").revision, 1);
        let status = reopened.status();
        assert_eq!(status.source, PersistenceSource::LastKnownGood);
        assert_eq!(status.state, PersistenceState::Degraded);
        assert_eq!(status.quarantined_files.len(), 1);
        let quarantined =
            directory.join(status.quarantined_files.first().expect("path"));
        assert_eq!(fs::read(quarantined).expect("quarantine bytes"), corrupt);
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn post_rename_commit_failure_restores_the_previous_snapshot() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store.commit(None, &loaded(1)).expect("commit first");
        super::FAIL_CURRENT_WRITE_AFTER_RENAME.with(|fail| fail.set(true));
        let error = store
            .commit(Some(&loaded(1)), &loaded(2))
            .expect_err("simulated post-rename failure");
        assert_eq!(error.code(), ErrorCode::Io);

        let (_, reopened) = open(&directory, RestorePolicy::Degraded);
        assert_eq!(reopened.expect("previous snapshot").revision, 1);
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn fail_closed_rejects_corrupt_primary() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store.commit(None, &loaded(1)).expect("commit first");
        store
            .commit(Some(&loaded(1)), &loaded(2))
            .expect("commit second");
        fs::write(directory.join(CURRENT_CONFIG_FILE), b"corrupt")
            .expect("corrupt primary");

        let error = PersistenceStore::open(
            directory.clone(),
            RestorePolicy::FailClosed,
        )
        .expect_err("fail-closed restore");
        assert_eq!(error.code(), ErrorCode::StateCorrupt);
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn corrupt_current_secret_can_fall_back_to_independent_last_good_secret() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store.commit(None, &loaded(1)).expect("commit first");
        store
            .commit(Some(&loaded(1)), &loaded(2))
            .expect("commit second");
        let (_, current) = open(&directory, RestorePolicy::Degraded);
        let current = current.expect("current state");
        fs::set_permissions(
            directory.join(current.secret_file),
            fs::Permissions::from_mode(0o644),
        )
        .expect("make current secret readable");

        let (reopened, recovered) = open(&directory, RestorePolicy::Degraded);
        assert_eq!(recovered.expect("last good state").revision, 1);
        assert_eq!(reopened.status().source, PersistenceSource::LastKnownGood);
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn modified_secret_content_is_rejected_by_its_content_hash() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store.commit(None, &loaded(1)).expect("commit first");
        store
            .commit(Some(&loaded(1)), &loaded(2))
            .expect("commit second");
        let (_, current) = open(&directory, RestorePolicy::Degraded);
        let current = current.expect("current state");
        fs::write(
            directory.join(current.secret_file),
            br#"{"format_version":1,"control_plane_secret":"modified"}"#,
        )
        .expect("modify secret");

        let (_, recovered) = open(&directory, RestorePolicy::Degraded);
        assert_eq!(recovered.expect("last good state").revision, 1);
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn degraded_mode_starts_without_state_when_both_copies_are_corrupt() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store.commit(None, &loaded(1)).expect("commit first");
        store
            .commit(Some(&loaded(1)), &loaded(2))
            .expect("commit second");
        fs::write(directory.join(CURRENT_CONFIG_FILE), b"corrupt current")
            .expect("corrupt current");
        fs::write(directory.join(LAST_GOOD_CONFIG_FILE), b"corrupt last good")
            .expect("corrupt last good");

        let (reopened, state) = open(&directory, RestorePolicy::Degraded);
        assert!(state.is_none());
        let status = reopened.status();
        assert_eq!(status.state, PersistenceState::Degraded);
        assert_eq!(status.quarantined_files.len(), 2);
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn fail_closed_rejects_missing_or_permissive_state() {
        let directory = test_directory();
        let error = PersistenceStore::open(
            directory.clone(),
            RestorePolicy::FailClosed,
        )
        .expect_err("missing state");
        assert_eq!(error.code(), ErrorCode::DependencyUnavailable);

        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store.commit(None, &loaded(1)).expect("commit first");
        fs::set_permissions(
            secret_file(&directory),
            fs::Permissions::from_mode(0o644),
        )
        .expect("make secret readable");
        let error = PersistenceStore::open(
            directory.clone(),
            RestorePolicy::FailClosed,
        )
        .expect_err("permissive secret");
        assert_eq!(error.code(), ErrorCode::StateCorrupt);
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn interrupted_atomic_write_never_exposes_partial_contents() {
        let directory = test_directory();
        let path = directory.join("snapshot.json");
        let old = br#"{"value":"old"}"#;
        let new = br#"{"value":"new"}"#;
        let stages = [
            AtomicWriteStage::BeforeTemporaryCreate,
            AtomicWriteStage::TemporaryCreated,
            AtomicWriteStage::ContentsWritten,
            AtomicWriteStage::FileSynced,
            AtomicWriteStage::BeforeRename,
            AtomicWriteStage::Renamed,
            AtomicWriteStage::BeforeDirectorySync,
            AtomicWriteStage::DirectorySynced,
        ];
        for interrupted in stages {
            fs::write(&path, old).expect("write old snapshot");
            let result = write_atomic(&path, new, &mut |stage| {
                if stage == interrupted {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "simulated power loss",
                    ))
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err(), "interruption {interrupted:?}");
            let visible = fs::read(&path).expect("visible snapshot");
            assert!(
                visible == old || visible == new,
                "partial snapshot after {interrupted:?}: {visible:?}"
            );
        }
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn concurrent_readers_see_only_complete_snapshot_pairs() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store.commit(None, &loaded(1)).expect("commit first");
        store
            .commit(Some(&loaded(1)), &loaded(2))
            .expect("commit second");

        let complete = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(4));
        let writer_directory = directory.clone();
        let writer_complete = Arc::clone(&complete);
        let writer_barrier = Arc::clone(&barrier);
        let writer = thread::spawn(move || {
            writer_barrier.wait();
            let (writer, _) = PersistenceStore::open(
                writer_directory,
                RestorePolicy::Degraded,
            )
            .expect("writer store");
            let mut previous = loaded(2);
            for revision in 3..=16 {
                let current = loaded(revision);
                writer
                    .commit(Some(&previous), &current)
                    .expect("replace snapshot");
                previous = current;
            }
            writer_complete.store(true, Ordering::Release);
        });
        let mut readers = Vec::new();
        for _ in 0..2 {
            let reader_complete = Arc::clone(&complete);
            let reader_barrier = Arc::clone(&barrier);
            let reader_directory = directory.clone();
            readers.push(thread::spawn(move || {
                reader_barrier.wait();
                while !reader_complete.load(Ordering::Acquire) {
                    let (_, loaded) = PersistenceStore::open(
                        reader_directory.clone(),
                        RestorePolicy::Degraded,
                    )
                    .expect("read complete snapshot");
                    assert!(loaded.is_some_and(|state| {
                        (1..=16).contains(&state.revision)
                    }));
                }
            }));
        }
        barrier.wait();
        let writer_result = writer.join();
        complete.store(true, Ordering::Release);
        writer_result.expect("writer");
        for reader in readers {
            reader.join().expect("reader");
        }
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn configuration_references_an_immutable_secret_sidecar() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store.commit(None, &loaded(7)).expect("write configuration");
        let (_, reopened) = open(&directory, RestorePolicy::Degraded);
        let loaded = reopened.expect("loaded configuration");
        assert_eq!(loaded.revision, 7);
        assert!(loaded.secret_file.starts_with(SECRET_DIRECTORY));
        assert!(loaded.secret_file.ends_with(".json"));
        assert!(directory.join(&loaded.secret_file).is_file());
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    #[cfg(feature = "core-network")]
    fn pending_transaction_round_trips_and_is_removed_after_finish() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store
            .begin_transaction(9, 0, &DesiredState::empty())
            .expect("begin transaction");
        let pending =
            store.pending_transactions().expect("pending transactions");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, 9);
        assert_eq!(pending[0].base_revision, 0);
        store.finish_transaction(9).expect("finish transaction");
        assert!(store.pending_transactions().expect("pending").is_empty());
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    #[cfg(feature = "core-network")]
    fn restarted_job_ids_do_not_overwrite_older_pending_transactions() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store
            .begin_transaction(9, 0, &DesiredState::empty())
            .expect("begin older transaction");
        store
            .begin_transaction(9, 1, &DesiredState::empty())
            .expect("begin newer transaction");
        store
            .finish_transaction(9)
            .expect("finish newer transaction");
        let pending = store.pending_transactions().expect("remaining pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].base_revision, 0);
        store
            .finish_recovered_transaction(&pending[0])
            .expect("finish recovered transaction");
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[cfg(feature = "core-network")]
    fn dhcp_lease() -> DhcpLease4 {
        DhcpLease4 {
            profile: "lan".to_owned(),
            link: LinkId::new(
                NetworkNamespaceId::new(1, 2),
                7,
                LinkIncarnation::new(9),
            ),
            network_key: "wired:mac:020000000001".to_owned(),
            profile_generation: 11,
            address: IpPrefix::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                24,
            )
            .expect("address"),
            server: Ipv4Addr::new(192, 0, 2, 1),
            routes: vec![Dhcp4Route {
                destination: None,
                gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            }],
            dns_servers: vec![Ipv4Addr::new(192, 0, 2, 53)],
            search_domains: vec!["example.test".to_owned()],
            mtu: Some(1400),
            original_mtu: Some(1500),
            route_metric: 100,
            lease_duration_seconds: 3600,
            renewed_at_unix_ms: 1_000,
            renew_at_unix_ms: 1_800_000,
            rebind_at_unix_ms: 3_000_000,
            expires_at_unix_ms: 3_600_000,
        }
    }

    #[test]
    #[cfg(feature = "core-network")]
    fn dhcp_leases_round_trip_atomically_and_are_removed() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        let lease = dhcp_lease();
        store
            .commit_dhcp4_leases(std::slice::from_ref(&lease))
            .expect("persist DHCP lease");
        assert!(directory.join(DHCP_LEASES_FILE).is_file());
        assert_eq!(store.load_dhcp4_leases().expect("load lease"), [lease]);

        store
            .commit_dhcp4_leases(&[])
            .expect("remove persisted lease");
        assert!(
            store
                .load_dhcp4_leases()
                .expect("empty lease set")
                .is_empty()
        );
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    #[cfg(feature = "core-network")]
    fn corrupt_dhcp_lease_snapshot_is_quarantined() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        fs::write(directory.join(DHCP_LEASES_FILE), b"{not-json")
            .expect("write corrupt lease snapshot");
        fs::set_permissions(
            directory.join(DHCP_LEASES_FILE),
            fs::Permissions::from_mode(0o600),
        )
        .expect("set lease permissions");
        assert!(store.load_dhcp4_leases().expect("degraded load").is_empty());
        assert_eq!(store.status().state, PersistenceState::Degraded);
        assert!(!directory.join(DHCP_LEASES_FILE).exists());
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    #[cfg(feature = "core-network")]
    fn fail_closed_rejects_a_corrupt_dhcp_lease_snapshot() {
        let directory = test_directory();
        let (store, _) = open(&directory, RestorePolicy::Degraded);
        store
            .commit(None, &loaded(1))
            .expect("commit configuration");
        drop(store);
        let lease_path = directory.join(DHCP_LEASES_FILE);
        fs::write(&lease_path, b"{not-json").expect("write corrupt leases");
        fs::set_permissions(&lease_path, fs::Permissions::from_mode(0o600))
            .expect("set lease permissions");

        let (store, _) = open(&directory, RestorePolicy::FailClosed);
        assert!(store.load_dhcp4_leases().is_err());
        fs::remove_dir_all(directory).expect("remove test directory");
    }
}

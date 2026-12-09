//! Profile transactions: the frame that serializes a change to one profile's
//! sign-in across processes, and the operations that run in it (sign-in,
//! logout, removal, forgetting plaintext, migration, verification).
//!
//! A change to a profile touches up to three stores: the DPAPI entry, the
//! keyring entry, and the pair `config.toml` + `enrollment.toml`. The frame
//! takes the entry lock of the profile's enrolled binding (and of the binding
//! a DPAPI sign-in creates), in entry-id order, then the configuration lock,
//! and re-reads the pair under the lock. If the re-read implies another set
//! of entry locks, everything is released and the frame starts again.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dpapi_store::{
    Binding, Commit, DistroGuid, EntryGuard, Error, ErrorKind, Expected, Lookup, Migration,
    Removal, Snapshot, Store, Timing, Version,
};
use zeroize::Zeroizing;

use crate::api::{ApiError, normalize_instance};
use crate::config::{
    AuthType, Pair, ProfileConfig, RawConfig, config_path, load_pair, load_pair_locked, save_file,
    section_mut, unknown_marker, validate_profile_name,
};
use crate::credentials::{self, StoredCredential};
use crate::dpapi::{self, Identity, check_size, not_signed_in, open_store, store_error};
use crate::enrollment::{Enrollment, Facts, RecordState, Records};
use crate::files::{ConfigLock, is_lock_timeout};

static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Turns the `--verbose` notes on or off for this process.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

/// A secret-free note shown only under `--verbose`.
pub fn note(message: &str) {
    if VERBOSE.load(Ordering::Relaxed) {
        eprintln!("{message}");
    }
}

pub fn warn(message: &str) {
    eprintln!("warning: {message}");
}

/// Warns when a durable write could not be confirmed on disk.
pub fn warn_unconfirmed(commit: Commit) {
    if commit == Commit::NotConfirmed {
        warn(
            "the change is saved but not confirmed on disk; a power loss now could bring back the previous contents",
        );
    }
}

const GUARD_WAIT: Duration = Duration::from_secs(90);
const RESTARTS: usize = 3;

/// Runs `take` until `confirm` accepts what it took, restarting at most
/// `RESTARTS` times. A restart releases what `take` returned.
fn acquire_with<H>(
    mut take: impl FnMut() -> Result<H, ApiError>,
    mut confirm: impl FnMut(&mut H) -> Result<bool, ApiError>,
    mut restarted: impl FnMut(),
) -> Result<H, ApiError> {
    for attempt in 0..=RESTARTS {
        let mut held = take()?;
        if confirm(&mut held)? {
            return Ok(held);
        }
        drop(held);
        if attempt < RESTARTS {
            restarted();
        }
    }
    Err(ApiError::Other(
        "the profile is being changed by another servicenow process; retry in a moment".into(),
    ))
}

/// What the enrollment record says about a profile on this machine.
enum Prior {
    Absent,
    Unreadable,
    Foreign(Box<Enrollment>),
    Own(Box<Enrollment>, Box<Binding>),
}

fn prior_of(profile: &str, pair: &Pair, identity: Option<&Identity>) -> Prior {
    match pair.records.state(profile) {
        RecordState::Absent => Prior::Absent,
        RecordState::Unreadable(_) => Prior::Unreadable,
        RecordState::Valid(record) => match identity {
            Some(identity) if !record.is_foreign(identity) => match record.binding(profile) {
                Ok(binding) => Prior::Own(record, Box::new(binding)),
                Err(_) => Prior::Unreadable,
            },
            _ => Prior::Foreign(record),
        },
    }
}

fn needs_store(profile: &str, pair: &Pair, extra: Option<&Binding>) -> bool {
    extra.is_some() || matches!(pair.records.state(profile), RecordState::Valid(_))
}

fn guard_bindings(
    profile: &str,
    pair: &Pair,
    identity: Option<&Identity>,
    extra: Option<&Binding>,
) -> Vec<Binding> {
    let mut bindings = Vec::new();
    if let Prior::Own(_, binding) = prior_of(profile, pair, identity) {
        bindings.push(*binding);
    }
    bindings.extend(extra.cloned());
    bindings.sort_by(|a, b| a.entry_id().as_str().cmp(b.entry_id().as_str()));
    bindings.dedup_by(|a, b| a.entry_id().as_str() == b.entry_id().as_str());
    bindings
}

fn ids_of(bindings: &[Binding]) -> Vec<String> {
    bindings
        .iter()
        .map(|binding| binding.entry_id().as_str().to_string())
        .collect()
}

/// The held state of a profile change: the entry guards, the configuration
/// lock and the pair read under it.
pub(crate) struct Held {
    store: Option<Store>,
    guards: Vec<EntryGuard>,
    ids: Vec<String>,
    lock: ConfigLock,
    pair: Pair,
}

/// A failed `set` of an entry.
enum Put {
    Failed(ApiError),
    /// The store reported an unknown outcome and neither the read that should
    /// settle it nor the repeated `set` confirmed the entry.
    Unknown(String),
}

impl Held {
    fn acquire(profile: &str, extra: Option<&Binding>) -> Result<Self, ApiError> {
        acquire_with(
            || {
                let pair = load_pair()?;
                let store = needs_store(profile, &pair, extra)
                    .then(open_store)
                    .transpose()?;
                let identity = store.as_ref().map(Identity::of);
                let bindings = guard_bindings(profile, &pair, identity.as_ref(), extra);
                let mut guards = Vec::new();
                if let Some(store) = &store {
                    for binding in &bindings {
                        guards.push(
                            store
                                .lock(binding, GUARD_WAIT)
                                .map_err(|e| store_error(&e))?,
                        );
                    }
                }
                crate::hooks::pause("frame-guarded")?;
                let lock = ConfigLock::acquire()?;
                Ok(Self {
                    store,
                    guards,
                    ids: ids_of(&bindings),
                    lock,
                    pair,
                })
            },
            |held| {
                let pair = load_pair_locked(&held.lock)?;
                if needs_store(profile, &pair, extra) && held.store.is_none() {
                    return Ok(false);
                }
                let identity = held.store.as_ref().map(Identity::of);
                let ids = ids_of(&guard_bindings(profile, &pair, identity.as_ref(), extra));
                if ids != held.ids {
                    return Ok(false);
                }
                held.pair = pair;
                Ok(true)
            },
            || note("profile changed by another process; restarting"),
        )
    }

    fn identity(&self) -> Option<Identity> {
        self.store.as_ref().map(Identity::of)
    }

    fn prior(&self, profile: &str) -> Prior {
        prior_of(profile, &self.pair, self.identity().as_ref())
    }

    fn delete(&mut self, binding: &Binding) -> Result<Removal, Error> {
        let store = self.store.as_ref().expect("a held guard has a store");
        let guard = self
            .guards
            .iter_mut()
            .find(|guard| guard.binding().entry_id().as_str() == binding.entry_id().as_str())
            .expect("the binding's guard is held");
        store.delete(guard)
    }

    /// Replaces the secret of `binding`'s entry, settling an unknown outcome
    /// by reading the entry back.
    fn put(&mut self, binding: &Binding, bytes: &[u8]) -> Result<(), Put> {
        let store = self.store.as_ref().expect("a held guard has a store");
        let guard = self
            .guards
            .iter_mut()
            .find(|guard| guard.binding().entry_id().as_str() == binding.entry_id().as_str())
            .expect("the binding's guard is held");
        match store.set(guard, bytes) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == ErrorKind::OutcomeUnknown => {
                match store.get_locked(guard, Timing::Bounded) {
                    Ok(Lookup::Found { secret, .. }) if secret.as_slice() == bytes => store
                        .set(guard, bytes)
                        .map(|_| ())
                        .map_err(|error| Put::Unknown(error.to_string())),
                    Ok(_) => Err(Put::Failed(store_error(&error))),
                    Err(read) => Err(Put::Unknown(read.to_string())),
                }
            }
            Err(error) => Err(Put::Failed(store_error(&error))),
        }
    }

    fn read(&mut self, binding: &Binding) -> Result<Lookup, Error> {
        let store = self.store.as_ref().expect("a held guard has a store");
        let guard = self
            .guards
            .iter()
            .find(|guard| guard.binding().entry_id().as_str() == binding.entry_id().as_str())
            .expect("the binding's guard is held");
        store.get_locked(guard, Timing::Bounded)
    }
}

fn kind_of(credential: &StoredCredential) -> &'static str {
    match credential {
        StoredCredential::Basic { .. } => "basic",
        StoredCredential::Browser { .. } => "browser",
        StoredCredential::Bearer { .. } => "bearer",
        StoredCredential::OAuth { .. } => "oauth",
    }
}

fn credential_bytes(credential: &StoredCredential) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    let bytes = Zeroizing::new(
        serde_json::to_vec(credential)
            .map_err(|error| ApiError::Other(format!("failed to encode credential: {error}")))?,
    );
    check_size(kind_of(credential), &bytes)?;
    Ok(bytes)
}

fn parse_credential(bytes: &[u8]) -> Result<StoredCredential, ApiError> {
    serde_json::from_slice(bytes)
        .map_err(|_| ApiError::Auth("the stored sign-in cannot be read; sign in again".into()))
}

fn auth_type_of(section: &ProfileConfig) -> Result<AuthType, ApiError> {
    section
        .auth_type
        .as_deref()
        .map(str::parse)
        .transpose()
        .map(Option::unwrap_or_default)
}

/// Whether the section keeps a credential `migrate` can move into the store.
pub fn has_legacy_credential(section: &ProfileConfig, auth_type: AuthType) -> bool {
    section.legacy_secret(auth_type).is_some()
        || (section.credential_store.as_deref() == Some("file") && section.credential.is_some())
}

// ---------------------------------------------------------------------------
// Reading an enrolled credential
// ---------------------------------------------------------------------------

/// Checks that an enrolled sign-in belongs to this distro and user and
/// matches the effective instance, auth type, username and client id,
/// without starting the bridge. Returns the opened store.
pub fn check_enrolled(
    profile: &str,
    record: &Enrollment,
    instance: &str,
    auth_type: AuthType,
    username: Option<&str>,
    client_id: Option<&str>,
) -> Result<Store, ApiError> {
    let store = open_store()?;
    if record.is_foreign(&Identity::of(&store)) {
        return Err(ApiError::InvalidInput(format!(
            "the sign-in for {profile} belongs to {}; sign in here with `{}`",
            record.owner(),
            login_command(profile)
        )));
    }
    record.check_effective(profile, instance, auth_type, username, client_id)?;
    Ok(store)
}

/// Reads the credential a profile's record addresses, after checking that the
/// record belongs to this machine and matches the effective values.
pub fn read_enrolled(
    profile: &str,
    record: &Enrollment,
    instance: &str,
    auth_type: AuthType,
    username: Option<&str>,
    client_id: Option<&str>,
) -> Result<(StoredCredential, Binding, Version), ApiError> {
    let store = check_enrolled(profile, record, instance, auth_type, username, client_id)?;
    let binding = record.binding(profile)?;
    match store
        .get(&binding, Timing::Bounded)
        .map_err(|e| store_error(&e))?
    {
        Lookup::Missing => Err(not_signed_in(profile)),
        Lookup::Found { secret, version } => {
            let credential = parse_credential(&secret)?;
            if kind_of(&credential) != auth_type.as_str() {
                return Err(ApiError::InvalidInput(format!(
                    "the stored sign-in for {profile} is not a {} sign-in; sign in again",
                    auth_type.as_str()
                )));
            }
            Ok((credential, binding, version))
        }
    }
}

/// Stores a rotated browser cookie if the entry is still the version the
/// command read. `None` means the rotation was skipped.
pub fn rotate_cookie(
    binding: &Binding,
    version: &Version,
    credential: &StoredCredential,
) -> Result<Option<Version>, ApiError> {
    let bytes = credential_bytes(credential)?;
    let store = open_store()?;
    let mut guard = match store.lock(binding, Duration::from_secs(5)) {
        Ok(guard) => guard,
        Err(error) if error.kind() == ErrorKind::LockTimeout => {
            note(
                "the sign-in is being changed by another process; the rotated cookie was not saved",
            );
            return Ok(None);
        }
        Err(error) => {
            warn(&format!(
                "the rotated cookie was not saved: {}",
                store_error(&error)
            ));
            return Ok(None);
        }
    };
    match store.set_if(
        &mut guard,
        Expected::Version(*version),
        &bytes,
        Timing::Bounded,
    ) {
        Ok(dpapi_store::Conditional::Stored(next)) => Ok(Some(next)),
        Ok(dpapi_store::Conditional::Changed) => {
            note(
                "the stored sign-in changed while the command ran; the rotated cookie was not saved",
            );
            Ok(None)
        }
        Err(error) => {
            warn(&format!(
                "the rotated cookie was not saved: {}",
                store_error(&error)
            ));
            Ok(None)
        }
    }
}

// ---------------------------------------------------------------------------
// Sign-in
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Dpapi,
    Keyring,
    Plaintext,
    /// A saved profile without a credential (an OAuth setup awaiting its client ID).
    Draft,
}

pub struct SignIn<'a> {
    pub profile: &'a str,
    /// The profile section without credential marker or inline credential.
    pub section: ProfileConfig,
    pub credential: Option<&'a StoredCredential>,
    pub target: Target,
}

/// The result of the secret-free availability check.
pub struct Preflight {
    guid: Option<DistroGuid>,
}

/// Checks the DPAPI store before any secret is read or browser started.
pub fn preflight() -> Result<Preflight, ApiError> {
    let store = open_store()?;
    Ok(Preflight {
        guid: dpapi::preflight(&store)?,
    })
}

fn enrollment_for(
    section: &ProfileConfig,
    identity: &Identity,
    guid: Option<&DistroGuid>,
) -> Result<Enrollment, ApiError> {
    let instance = section
        .instance
        .as_deref()
        .ok_or_else(|| ApiError::InvalidInput("the profile has no instance".into()))?;
    Enrollment::new(
        &Facts {
            instance,
            auth_type: auth_type_of(section)?,
            username: section.username.as_deref(),
            client_id: section.client_id.as_deref(),
        },
        identity,
        guid,
    )
}

/// Refuses to create a profile whose name starts with `-`: every command
/// that takes a profile name would read it as an option. A profile that
/// already has such a name stays usable through `--profile=<name>`.
pub fn refuse_new_option_like_name(profile: &str) -> Result<(), ApiError> {
    if profile.starts_with('-') && load_pair()?.file.section(profile).is_none() {
        return Err(ApiError::InvalidInput(format!(
            "a new profile name cannot start with '-' ('{profile}'), which commands would read as an option; choose one that starts with a letter, digit or '_'"
        )));
    }
    Ok(())
}

/// Saves a sign-in (or a credential-less draft) for a profile.
pub fn sign_in(request: SignIn<'_>, preflight: Option<&Preflight>) -> Result<(), ApiError> {
    validate_profile_name(request.profile)?;
    match request.target {
        Target::Dpapi => {
            let preflight = preflight.expect("a DPAPI sign-in runs the preflight first");
            let credential = request
                .credential
                .expect("a DPAPI sign-in carries a credential");
            let bytes = credential_bytes(credential)?;
            let store = open_store()?;
            let enrollment = enrollment_for(
                &request.section,
                &Identity::of(&store),
                preflight.guid.as_ref(),
            )?;
            let binding = enrollment.binding(request.profile)?;
            let mut held = Held::acquire(request.profile, Some(&binding))?;
            dpapi_sign_in(&mut held, &request, &enrollment, &binding, &bytes)
        }
        Target::Draft => save_draft(request.profile, request.section).map(|_| ()),
        _ => {
            let mut held = Held::acquire(request.profile, None)?;
            replace(&mut held, &request)
        }
    }
}

/// What saving a credential-less draft did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Draft {
    Saved,
    /// The profile already has a sign-in, which is kept; nothing changed.
    KeptSignIn,
}

/// Saves a credential-less draft for a profile (an OAuth setup awaiting its
/// client ID), unless the profile already has a sign-in: a draft carries no
/// credential, so saving it over one would only lose it.
pub fn save_draft(profile: &str, section: ProfileConfig) -> Result<Draft, ApiError> {
    validate_profile_name(profile)?;
    let mut held = Held::acquire(profile, None)?;
    let signed_in = !matches!(held.prior(profile), Prior::Absent)
        || held.pair.file.section(profile).is_some_and(|section| {
            section.holds_plaintext()
                || matches!(
                    section.credential_store.as_deref(),
                    Some("keyring") | Some("dpapi")
                )
        });
    if signed_in {
        return Ok(Draft::KeptSignIn);
    }
    replace(
        &mut held,
        &SignIn {
            profile,
            section,
            credential: None,
            target: Target::Draft,
        },
    )?;
    Ok(Draft::Saved)
}

fn restore(held: &Held, previous: &RawConfig) -> Result<(), ApiError> {
    save_file(previous, &held.lock).map(warn_unconfirmed)
}

fn dpapi_sign_in(
    held: &mut Held,
    request: &SignIn<'_>,
    enrollment: &Enrollment,
    binding: &Binding,
    bytes: &[u8],
) -> Result<(), ApiError> {
    let profile = request.profile;
    let previous = held.pair.file.clone();
    let prior = held.prior(profile);
    let old_binding = match &prior {
        Prior::Own(_, old) => Some((**old).clone()),
        _ => None,
    };
    let same = old_binding.as_ref() == Some(binding);
    let different = old_binding.is_some() && !same;
    if matches!(prior, Prior::Unreadable) {
        warn(&format!(
            "the enrollment record for {profile} was unreadable and is replaced"
        ));
    }

    match held.put(binding, bytes) {
        Ok(()) => {}
        Err(Put::Failed(error)) => return Err(error),
        Err(Put::Unknown(detail)) => {
            if same {
                return Err(ApiError::Other(format!(
                    "the saved sign-in may have been replaced ({detail}); run `servicenow auth verify`"
                )));
            }
            if let Err(error) = held.delete(binding) {
                note(&format!("the new entry could not be removed: {error}"));
            }
            return Err(ApiError::Other(format!(
                "sign-in outcome unknown: {detail}; run `servicenow auth verify`"
            )));
        }
    }

    let discard_new = |held: &mut Held| {
        if !same && let Err(error) = held.delete(binding) {
            warn(&entry_left(&error));
        }
    };

    let mut section = request.section.clone();
    keep_unused_legacy(profile, &previous, &mut section)?;
    section.credential_store = Some("dpapi".into());
    let mut file = previous.clone();
    file.set_section(profile, section);
    file.active_profile = Some(profile.into());
    match save_file(&file, &held.lock) {
        Ok(commit) => warn_unconfirmed(commit),
        Err(error) if same => {
            return Err(ApiError::Other(format!(
                "signed in; the profile settings could not be saved: {error}"
            )));
        }
        Err(error) => {
            discard_new(held);
            return Err(error);
        }
    }

    if !same {
        let mut records = held.pair.records.clone();
        records.set(profile, enrollment)?;
        match records.save(&held.lock) {
            Ok(Commit::Confirmed) => {
                if let Some(old) = &old_binding
                    && let Err(error) = held.delete(old)
                {
                    warn(&entry_left(&error));
                }
            }
            Ok(Commit::NotConfirmed) => {
                warn_unconfirmed(Commit::NotConfirmed);
                if different {
                    warn(
                        "the previous sign-in's encrypted entry was kept because the new enrollment record is not confirmed on disk; it stays in the DPAPI store, inside the at-rest guarantee",
                    );
                }
            }
            Err(error) => {
                discard_new(held);
                return Err(match restore(held, &previous) {
                    Ok(()) => ApiError::Other(format!("sign-in failed: {error}")),
                    Err(_) if different => ApiError::Other(
                        "sign-in failed; the old sign-in remains but no longer matches the profile; run auth login again"
                            .into(),
                    ),
                    Err(restore_error) => ApiError::Other(format!(
                        "sign-in failed; the previous sign-in could not be restored: {restore_error}"
                    )),
                });
            }
        }
    }

    if previous
        .section(profile)
        .and_then(|section| section.credential_store.as_deref())
        == Some("keyring")
        && let Err(error) = credentials::delete(profile)
    {
        warn(&format!(
            "the previous keyring entry could not be removed: {error}"
        ));
    }
    Ok(())
}

/// Undoes a keyring sign-in whose config write failed: restores the entry
/// the config still points at, or removes the new one when there was none.
fn undo_keyring(profile: &str, kept: Option<Result<StoredCredential, ApiError>>) {
    let undone = match kept {
        Some(Ok(previous)) => credentials::store(profile, &previous),
        Some(Err(error)) => {
            warn(&format!(
                "the previous keyring entry could not be read ({error}); the new sign-in stays in the keychain"
            ));
            return;
        }
        None => credentials::delete(profile).map(|_| ()),
    };
    if let Err(error) = undone {
        warn(&format!("the keyring entry could not be restored: {error}"));
    }
}

/// A sign-in to the keyring or the config file, or a draft: the backend
/// switch order (config, record, entry).
fn replace(held: &mut Held, request: &SignIn<'_>) -> Result<(), ApiError> {
    let profile = request.profile;
    let previous = held.pair.file.clone();
    let prior = held.prior(profile);
    let prev_marker = previous
        .section(profile)
        .and_then(|section| section.credential_store.clone());
    let credential = request.credential;
    // The keyring entry the unchanged config still points at, restored if
    // the config write below fails.
    let kept = (request.target == Target::Keyring && prev_marker.as_deref() == Some("keyring"))
        .then(|| credentials::load(profile));
    if request.target == Target::Keyring {
        credentials::store(
            profile,
            credential.expect("a keyring sign-in carries a credential"),
        )?;
    }
    let mut section = request.section.clone();
    keep_unused_legacy(profile, &previous, &mut section)?;
    match request.target {
        Target::Keyring => section.credential_store = Some("keyring".into()),
        Target::Plaintext => {
            section.credential_store = Some("plaintext".into());
            section.credential = credential.cloned();
        }
        Target::Dpapi | Target::Draft => {}
    }
    let mut file = previous.clone();
    file.set_section(profile, section.clone());
    file.active_profile = Some(profile.into());
    let has_record = !matches!(prior, Prior::Absent);
    let commit = match save_file(&file, &held.lock) {
        Ok(commit) => commit,
        Err(error) => {
            if request.target == Target::Keyring {
                undo_keyring(profile, kept);
            }
            return Err(if has_record {
                ApiError::Other(format!(
                    "the switch failed: {error}; the previous sign-in is unchanged"
                ))
            } else {
                error
            });
        }
    };
    let mut entry_removable = true;
    if has_record {
        if commit == Commit::NotConfirmed {
            return Err(ApiError::Other(
                "the configuration change is not confirmed on disk; run the command again".into(),
            ));
        }
        if matches!(prior, Prior::Unreadable) {
            warn(&format!(
                "the enrollment record for {profile} was unreadable and is replaced"
            ));
        }
        let mut records = held.pair.records.clone();
        records.remove(profile);
        match records.save(&held.lock) {
            Ok(Commit::Confirmed) => {}
            Ok(Commit::NotConfirmed) => {
                entry_removable = false;
                warn(
                    "the previous sign-in's encrypted entry was kept because the record removal is not confirmed on disk",
                );
            }
            Err(error) => {
                let same_fields = match &prior {
                    Prior::Own(record, _) => record
                        .check_effective(
                            profile,
                            section.instance.as_deref().unwrap_or_default(),
                            auth_type_of(&section)?,
                            section.username.as_deref(),
                            section.client_id.as_deref(),
                        )
                        .is_ok(),
                    _ => false,
                };
                return Err(ApiError::Other(if same_fields {
                    format!(
                        "the previous sign-in record could not be removed: {error}; run the command again"
                    )
                } else {
                    format!(
                        "the previous sign-in record could not be removed: {error}; the profile refuses use until you run the command again"
                    )
                }));
            }
        }
    } else {
        warn_unconfirmed(commit);
    }
    match &prior {
        Prior::Own(_, binding) if entry_removable => {
            if let Err(error) = held.delete(binding) {
                warn(&entry_left(&error));
            }
        }
        Prior::Foreign(record) => warn(&format!(
            "the sign-in from {} was detached; its encrypted entry remains there",
            record.owner()
        )),
        _ => {}
    }
    if prev_marker.as_deref() == Some("keyring")
        && request.target != Target::Keyring
        && let Err(error) = credentials::delete(profile)
    {
        warn(&format!(
            "the previous keyring entry could not be removed: {error}"
        ));
    }
    Ok(())
}

/// Keeps in the `section` a sign-in saves over the `previous` one the legacy
/// fields that hold a secret its method does not read, naming each, as
/// `forget-plaintext` keeps them: the sign-in replaces only the field it
/// reads, and dropping another would lose a secret nothing else holds.
fn keep_unused_legacy(
    profile: &str,
    previous: &RawConfig,
    section: &mut ProfileConfig,
) -> Result<(), ApiError> {
    let Some(old) = previous.section(profile) else {
        return Ok(());
    };
    let auth_type = auth_type_of(section)?;
    let (_, kept) = old.clone().clear_superseded(auth_type);
    for field in kept {
        match field {
            "password" => section.password.clone_from(&old.password),
            "token" => section.token.clone_from(&old.token),
            other => unreachable!("`clear_superseded` names no `{other}` field"),
        }
        warn(&format!(
            "profile {profile} also keeps a `{field}` field that its {} sign-in does not use, so it stays in the config; delete it by hand if you no longer need it",
            auth_type.as_str()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Logout and removal
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retire {
    Logout,
    Remove,
}

pub struct Retired {
    /// Whether a stored credential, record or profile was removed.
    pub removed: bool,
    /// Plaintext of the profile that remains.
    pub remaining: Vec<PathBuf>,
    /// `remaining`, sorted for the warning that names it.
    pub copies: Copies,
}

/// Logs a profile out, or removes it, together with its stored credential.
pub fn retire(profile: &str, how: Retire) -> Result<Retired, ApiError> {
    validate_profile_name(profile)?;
    let mut held = Held::acquire(profile, None)?;
    let prior = held.prior(profile);
    let section = held.pair.file.section(profile).cloned();
    if section.is_none() && matches!(prior, Prior::Absent) {
        return Err(ApiError::NotFound(format!("config profile '{profile}'")));
    }
    let marker = section
        .as_ref()
        .and_then(|section| section.credential_store.clone());
    let known = matches!(
        marker.as_deref(),
        None | Some("keyring" | "file" | "plaintext" | "dpapi")
    );
    // With a record the record decides; the marker matters only without one.
    if !known && matches!(prior, Prior::Absent) {
        let marker = marker.as_deref().unwrap_or_default();
        match how {
            Retire::Logout => return Err(unknown_marker(profile, marker)),
            Retire::Remove => warn(&format!(
                "profile {profile} used the unknown credential store `{marker}`; anything it holds there was left in place"
            )),
        }
    }

    let mut removed = false;
    match &prior {
        Prior::Own(_, binding) => match held.delete(binding) {
            Ok(Removal::Deleted) => removed = true,
            Ok(Removal::Missing) => {}
            Err(error) => warn(&entry_left(&error)),
        },
        Prior::Foreign(record) => warn(&format!(
            "the sign-in from {} was detached; its encrypted entry remains there",
            record.owner()
        )),
        Prior::Unreadable => warn(&format!(
            "the enrollment record for {profile} was unreadable and is removed"
        )),
        Prior::Absent => {}
    }
    if marker.as_deref() == Some("keyring") {
        removed |= credentials::delete(profile)?;
    } else if (!matches!(prior, Prior::Absent) || marker.as_deref() == Some("dpapi"))
        && credentials::available().is_ok()
    {
        match credentials::delete(profile) {
            Ok(stray) => removed |= stray,
            Err(error) => warn(&format!(
                "a keyring entry for {profile} may remain in the OS keychain ({error})"
            )),
        }
    }

    let mut file = held.pair.file.clone();
    let mut changed = false;
    let mut commit = Commit::Confirmed;
    if let Some(section) = &section {
        match how {
            Retire::Logout => {
                let plaintext = section.holds_plaintext();
                if marker.is_some() || plaintext {
                    let target = section_mut(&mut file, profile)?;
                    target.clear_plaintext();
                    target.credential_store = None;
                    changed = true;
                    removed |= plaintext;
                }
            }
            Retire::Remove => {
                file.remove_section(profile);
                changed = true;
                removed = true;
            }
        }
    }
    if changed {
        commit = save_file(&file, &held.lock)?;
    }
    if !matches!(prior, Prior::Absent) {
        if commit == Commit::NotConfirmed {
            return Err(ApiError::Other(
                "the configuration change is not confirmed on disk; run the command again".into(),
            ));
        }
        let mut records = held.pair.records.clone();
        records.remove(profile);
        match records.save(&held.lock) {
            Ok(commit) => warn_unconfirmed(commit),
            Err(error) => {
                return Err(ApiError::Other(format!(
                    "the profile's enrollment record could not be removed: {error}; run the command again"
                )));
            }
        }
        removed = true;
    } else {
        warn_unconfirmed(commit);
    }
    removed |= remove_leftovers(profile, &Discard::Section, &file);
    // A retirement that skipped the config write still clears old staged
    // copies; one that could not be removed is reported below.
    let _ = dpapi_store::durable::remove_stale_staged(&config_path());
    let remaining = locations(profile, &file);
    let copies = sort_copies(profile, &remaining, &file, false, Cleanup::Done);
    Ok(Retired {
        removed,
        remaining,
        copies,
    })
}

// ---------------------------------------------------------------------------
// Plaintext copies
// ---------------------------------------------------------------------------

/// Every place plaintext of the profile may remain: the config file while
/// its section holds any, staged copies of it that may hold some, and
/// leftover temporary files that hold some or cannot be read; or, when the
/// config directory cannot be listed, that directory, where such copies
/// cannot be ruled out. [`Copies`] sorts them by what clears them.
pub(crate) fn locations(profile: &str, file: &RawConfig) -> Vec<PathBuf> {
    let path = config_path();
    let mut found = Vec::new();
    if file
        .section(profile)
        .is_some_and(ProfileConfig::holds_plaintext)
    {
        found.push(path.clone());
    }
    match dpapi_store::durable::staged_copies(&path) {
        Ok(staged) => found.extend(
            staged
                .into_iter()
                .filter(|copy| staged_may_hold(copy, profile)),
        ),
        Err(_) => found.extend(path.parent().map(Path::to_path_buf)),
    }
    found.extend(leftovers(profile));
    found
}

/// The sign-in methods whose legacy field holds the profile's credential,
/// read from its `section`: the saved method, and without an enrollment
/// record also the one `SERVICENOW_AUTH_TYPE` makes the commands use, as
/// [`remaining_plaintext`] reads the config file. `None` when there is no
/// section or a method that decides cannot be read, where every legacy
/// field counts.
fn credential_methods(section: Option<&ProfileConfig>, recorded: bool) -> Option<Vec<AuthType>> {
    let section = section?.trimmed();
    let saved = auth_type_of(&section).ok()?;
    if recorded {
        return Some(vec![saved]);
    }
    let used = crate::config::effective_auth_type(&section).ok()?;
    Some(vec![saved, used])
}

/// Whether a copy's `section` holds the credential: an inline one, or a
/// legacy field one of `methods` reads (any legacy field, without them). A
/// legacy field means what the copy's own sign-in reads it as, so it counts
/// only when that sign-in uses one of `methods`.
fn holds_credential(section: &ProfileConfig, methods: Option<&[AuthType]>) -> bool {
    match methods {
        None => section.holds_plaintext(),
        Some(methods) => {
            let section = section.trimmed();
            let own = [
                auth_type_of(&section).ok(),
                crate::config::effective_auth_type(&section).ok(),
            ];
            section.credential.is_some()
                || methods.iter().any(|method| {
                    own.contains(&Some(*method)) && section.legacy_secret(*method).is_some()
                })
        }
    }
}

/// Whether a staged copy of the configuration may hold the profile's
/// plaintext. Its name belongs to this tool's writes, so a copy that cannot
/// be read or parsed counts as holding it, as does one that is not a regular
/// file; one removed meanwhile does not.
fn staged_may_hold(copy: &Path, profile: &str) -> bool {
    match read_regular(copy) {
        Ok(Some(content)) => toml::from_str::<RawConfig>(&content).map_or(true, |raw| {
            raw.section(profile)
                .is_some_and(ProfileConfig::holds_plaintext)
        }),
        Ok(None) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Whether a copy of the configuration is known to hold a copy of the
/// `stored` credential of a sign-in as `auth_type`: it parses, and its
/// section for the profile holds, inline or in the legacy field its own
/// saved method reads (never an override from the environment), a
/// credential the stored one supersedes (see [`superseded_by`]): one of
/// the same kind, with the same password, bearer token or OAuth client
/// secret.
fn holds_stored_at(
    copy: &Path,
    profile: &str,
    auth_type: AuthType,
    stored: &StoredCredential,
) -> bool {
    let copy_of = |plain: &StoredCredential| superseded_by(plain, stored);
    read_regular(copy)
        .ok()
        .flatten()
        .and_then(|content| toml::from_str::<RawConfig>(&content).ok())
        .is_some_and(|raw| {
            raw.section(profile).is_some_and(|section| {
                let section = section.trimmed();
                section.credential.as_ref().is_some_and(copy_of)
                    || auth_type_of(&section).is_ok_and(|own| own == auth_type)
                        && section
                            .legacy_secret(auth_type)
                            .and_then(|secret| legacy_credential(auth_type, secret))
                            .is_some_and(|plain| copy_of(&plain))
            })
        })
}

/// The content of `path` when it is a regular file, or `None` for anything
/// else (a symlink, a FIFO, a device), which is never opened: reading a FIFO
/// would block until a writer appeared.
fn read_regular(path: &Path) -> std::io::Result<Option<String>> {
    if std::fs::symlink_metadata(path)?.is_file() {
        std::fs::read_to_string(path).map(Some)
    } else {
        Ok(None)
    }
}

/// Whether `name` is a `tempfile::NamedTempFile` name with the default
/// prefix: `.tmp` followed by six alphanumerics.
fn is_named_temp(name: &str) -> bool {
    name.strip_prefix(".tmp")
        .is_some_and(|rest| rest.len() == 6 && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// `path` read as a configuration, when it is a regular file that parses.
fn parse_at(path: &Path) -> Option<RawConfig> {
    read_regular(path)
        .ok()
        .flatten()
        .and_then(|content| toml::from_str::<RawConfig>(&content).ok())
}

/// The temporary files an interrupted earlier writer left in the config
/// directory, which an earlier version wrote there.
fn named_temps() -> Vec<PathBuf> {
    let path = config_path();
    let Some(dir) = path.parent() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| is_named_temp(&entry.file_name().to_string_lossy()))
        .map(|entry| entry.path())
        .collect()
}

/// Leftover temporary files that parse as a configuration whose section for
/// the profile holds plaintext, and regular ones that cannot be read or
/// parsed, which may: an interrupted write can cut a copy off after a
/// secret. One that is not a regular file is not a copy of the
/// configuration.
fn leftovers(profile: &str) -> Vec<PathBuf> {
    named_temps()
        .into_iter()
        .filter(|path| match read_regular(path) {
            Ok(Some(content)) => toml::from_str::<RawConfig>(&content).map_or(true, |raw| {
                raw.section(profile)
                    .is_some_and(ProfileConfig::holds_plaintext)
            }),
            Ok(None) => false,
            Err(error) => {
                error.kind() != std::io::ErrorKind::NotFound
                    && std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
            }
        })
        .collect()
}

/// What a command removes from the profile's section on purpose, so a
/// leftover copy holding it may go.
enum Discard<'a> {
    /// Every secret of the section: `logout` and `profile remove`.
    Section,
    /// The plaintext `forget-plaintext` checked against the `stored`
    /// credential of a sign-in as the method: the inline credential and the
    /// legacy field the method reads, where the stored one supersedes them.
    Superseded(AuthType, &'a StoredCredential),
}

/// The secrets a user sets in `section`, which only they can restore: the
/// legacy fields, and the password, bearer token or OAuth client secret of
/// an inline credential. OAuth tokens and session cookies are rotated by the
/// tool and are not among them. A legacy field reads trimmed, as the
/// sign-in reads it, and a blank one holds nothing; an inline secret is
/// used as written, so it is compared as written, and an empty one holds
/// nothing.
fn user_secrets(section: &ProfileConfig) -> Vec<String> {
    let inline = section
        .credential
        .as_ref()
        .and_then(|credential| match credential {
            StoredCredential::Basic { password } => Some(password.as_str()),
            StoredCredential::Bearer { access_token } => Some(access_token.as_str()),
            StoredCredential::OAuth { client_secret, .. } => client_secret.as_deref(),
            StoredCredential::Browser { .. } => None,
        });
    [AuthType::Basic, AuthType::Bearer]
        .into_iter()
        .filter_map(|method| section.legacy_secret(method))
        .chain(
            inline
                .filter(|secret| !secret.is_empty())
                .map(str::to_owned),
        )
        .collect()
}

/// Every section of `raw`.
fn sections(raw: &RawConfig) -> impl Iterator<Item = &ProfileConfig> {
    std::iter::once(&raw.default).chain(raw.profiles.values())
}

/// Whether the leftover copy `raw` holds no secret the user set that would
/// be lost with it: each is in `kept`, the configuration just written, or
/// is one the command removes from the profile's section on purpose.
fn superseded_leftover(
    raw: &RawConfig,
    profile: &str,
    discard: &Discard,
    kept: &RawConfig,
) -> bool {
    let kept: std::collections::HashSet<String> = sections(kept).flat_map(user_secrets).collect();
    // The profile's section is the one `section` selects: `[default]` for
    // the default profile, never a `[profiles.default]` beside it.
    let target = raw.section(profile);
    sections(raw).all(|section| {
        let needed = if !target.is_some_and(|target| std::ptr::eq(target, section)) {
            user_secrets(section)
        } else {
            match discard {
                Discard::Section => Vec::new(),
                Discard::Superseded(auth_type, stored) => {
                    let mut rest = section.trimmed();
                    // A legacy field means what the copy's own method reads
                    // it as: a `token` saved for a bearer sign-in is a secret
                    // the user set, even when the profile now uses OAuth.
                    let legacy = rest
                        .legacy_secret(*auth_type)
                        .filter(|_| auth_type_of(&rest).is_ok_and(|own| own == *auth_type))
                        .and_then(|secret| legacy_credential(*auth_type, secret));
                    if legacy.is_some_and(|plain| superseded_by(&plain, stored)) {
                        match auth_type {
                            AuthType::Basic => rest.password = None,
                            AuthType::Bearer | AuthType::OAuth => rest.token = None,
                            AuthType::Browser => {}
                        }
                    }
                    if rest
                        .credential
                        .as_ref()
                        .is_some_and(|plain| superseded_by(plain, stored))
                    {
                        rest.credential = None;
                    }
                    user_secrets(&rest)
                }
            }
        };
        needed.iter().all(|secret| kept.contains(secret))
    })
}

/// Removes the leftover temporary files holding the profile's plaintext
/// whose every secret `discard` removes or `kept`, the configuration just
/// written, holds; a leftover holding another secret is kept and named with
/// the reason, as is one that could not be removed. One that cannot be read
/// or parsed is kept without a word here: it stays among the locations, and
/// the caller names it. Returns whether any was removed.
fn remove_leftovers(profile: &str, discard: &Discard, kept: &RawConfig) -> bool {
    let config = config_path();
    let mut removed = false;
    for path in named_temps() {
        let Some(raw) = parse_at(&path) else {
            continue;
        };
        if !raw
            .section(profile)
            .is_some_and(ProfileConfig::holds_plaintext)
        {
            continue;
        }
        if !superseded_leftover(&raw, profile, discard, kept) {
            warn(&format!(
                "a leftover copy of the configuration, {}, holds a secret that {} does not, so it is kept",
                one_line(&path),
                one_line(&config)
            ));
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => removed = true,
            Err(error) => warn(&format!(
                "a leftover copy of the configuration could not be removed: {} ({error})",
                path.display()
            )),
        }
    }
    removed
}

/// The credential a legacy inline `password` or `token` field stands for.
fn legacy_credential(auth_type: AuthType, secret: String) -> Option<StoredCredential> {
    match auth_type {
        AuthType::Basic => Some(StoredCredential::Basic { password: secret }),
        AuthType::Bearer => Some(StoredCredential::Bearer {
            access_token: secret,
        }),
        AuthType::OAuth => Some(StoredCredential::OAuth {
            access_token: secret,
            refresh_token: None,
            expires_at: None,
            client_secret: None,
        }),
        AuthType::Browser => None,
    }
}

/// Whether a plaintext copy holds no secret the user set that the store
/// lacks. A password, a bearer token and an OAuth client secret change only
/// when the user changes them, so a different value is a newer secret.
/// OAuth tokens and session cookies are rotated by the tool into the store,
/// so the plaintext copy of those is older by design.
fn superseded_by(plain: &StoredCredential, stored: &StoredCredential) -> bool {
    match (plain, stored) {
        (
            StoredCredential::Basic { password: plain },
            StoredCredential::Basic { password: stored },
        )
        | (
            StoredCredential::Bearer {
                access_token: plain,
            },
            StoredCredential::Bearer {
                access_token: stored,
            },
        ) => plain == stored,
        (
            StoredCredential::OAuth {
                client_secret: plain,
                ..
            },
            StoredCredential::OAuth {
                client_secret: stored,
                ..
            },
        ) => plain.is_none() || plain == stored,
        (StoredCredential::Browser { .. }, StoredCredential::Browser { .. }) => true,
        _ => false,
    }
}

/// Whether the plaintext `forget-plaintext` checks in `section` (the inline
/// credential and the legacy field `auth_type` reads) holds a secret the
/// `stored` credential lacks, so `forget-plaintext` keeps it.
fn holds_newer_plaintext(
    section: &ProfileConfig,
    auth_type: AuthType,
    stored: &StoredCredential,
) -> bool {
    let section = section.trimmed();
    section
        .legacy_secret(auth_type)
        .and_then(|secret| legacy_credential(auth_type, secret))
        .into_iter()
        .chain(section.credential.clone())
        .any(|plain| !superseded_by(&plain, stored))
}

/// Refuses a profile the configuration file has no section for.
fn require_section(profile: &str) -> Result<(), ApiError> {
    validate_profile_name(profile)?;
    match load_pair()?.file.section(profile) {
        Some(_) => Ok(()),
        None => Err(ApiError::NotFound(format!("config profile '{profile}'"))),
    }
}

/// What `auth forget-plaintext` did.
pub struct Forgotten {
    /// Whether a plaintext copy was removed from the file or a leftover.
    pub removed: bool,
    /// Plaintext that remains on disk: copies of the credential, and the
    /// config file while it keeps legacy fields the sign-in does not use.
    pub remaining: Vec<PathBuf>,
    /// The plaintext among `remaining` outside the config file, sorted for
    /// the warning and the summary that name it. The config file no longer
    /// holds a copy of the credential: what plaintext stays in it are the
    /// kept fields named in their own warnings.
    pub copies: Copies,
    /// Whether the rewritten config file is confirmed on disk.
    pub confirmed: bool,
}

/// Removes the inline credential after confirming the store holds the sign-in.
pub fn forget_plaintext(profile: &str) -> Result<Forgotten, ApiError> {
    require_section(profile)?;
    let mut held = Held::acquire(profile, None)?;
    let (record, binding) = match held.prior(profile) {
        Prior::Own(record, binding) => (record, binding),
        Prior::Foreign(record) => {
            return Err(ApiError::InvalidInput(format!(
                "the sign-in for {profile} belongs to {}; run this where it was made",
                record.owner()
            )));
        }
        Prior::Absent | Prior::Unreadable => {
            let by_choice =
                held.pair.file.section(profile).is_some_and(|section| {
                    section.credential_store.as_deref() == Some("plaintext")
                });
            let state = if by_choice {
                "keeps its credential in plaintext by choice and is not enrolled in the DPAPI store"
            } else {
                "is not enrolled in the DPAPI store"
            };
            let next = if !dpapi::is_dpapi_platform() {
                format!(
                    "the DPAPI store is only on Windows and WSL, so run `{}` to store the credential in the OS keychain",
                    login_command(profile)
                )
            } else if by_choice {
                format!("run {}", dpapi_login_advice(profile))
            } else {
                format!(
                    "run `servicenow auth migrate {}` or `{}` first",
                    profile_option(profile),
                    login_command(profile)
                )
            };
            return Err(ApiError::InvalidInput(format!(
                "profile {profile} {state}; {next}"
            )));
        }
    };
    let stored = match held.read(&binding).map_err(|e| store_error(&e))? {
        Lookup::Missing => return Err(not_signed_in(profile)),
        Lookup::Found { secret, .. } => parse_credential(&secret)?,
    };
    if kind_of(&stored) != record.kind {
        return Err(ApiError::InvalidInput(format!(
            "the stored sign-in for {profile} is a {} sign-in but the record says {}; run `{}`",
            kind_of(&stored),
            record.kind,
            login_command(profile)
        )));
    }
    let section = held
        .pair
        .file
        .section(profile)
        .ok_or_else(|| ApiError::NotFound(format!("config profile '{profile}'")))?
        .trimmed();
    check_saved(profile, &section, &record)?;
    let auth_type = auth_type_of(&section)?;
    if holds_newer_plaintext(&section, auth_type, &stored) {
        return Err(ApiError::InvalidInput(format!(
            "the plaintext credential of {profile} differs from the one in the DPAPI store, so it is kept; to store it, run `{} --credential-store dpapi`",
            login_command(profile)
        )));
    }
    let config = config_path();
    // The staged copies known to hold a copy of the stored credential: the
    // config write prunes them, which removes a copy of it as surely as a
    // leftover. Any other staged copy is pruned too, but nothing shows it
    // held one.
    let staged: Vec<_> = locations(profile, &held.pair.file)
        .into_iter()
        .filter(|path| {
            *path != config
                && !path
                    .file_name()
                    .is_some_and(|name| is_named_temp(&name.to_string_lossy()))
                && holds_stored_at(path, profile, auth_type, &stored)
        })
        .collect();
    let mut file = held.pair.file.clone();
    let section = section_mut(&mut file, profile)?;
    let (in_file, kept) = section.clear_superseded(auth_type);
    section.credential_store = Some("dpapi".into());
    for field in &kept {
        warn(&format!(
            "profile {profile} also keeps a `{field}` field that its {} sign-in does not use, so nothing checked it against the DPAPI store and it stays in the config; delete it by hand if you no longer need it",
            auth_type.as_str()
        ));
    }
    let commit = save_file(&file, &held.lock)?;
    warn_unconfirmed(commit);
    if commit == Commit::NotConfirmed {
        // A second run finds nothing to remove and rewrites the same file,
        // which confirms it.
        warn(&format!(
            "run `servicenow auth forget-plaintext {}` again to confirm the removal",
            profile_option(profile)
        ));
    }
    let in_leftovers = remove_leftovers(profile, &Discard::Superseded(auth_type, &stored), &file);
    let remaining = locations(profile, &file);
    let pruned = staged.iter().any(|path| {
        std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    });
    let outside: Vec<_> = remaining
        .iter()
        .filter(|path| **path != config)
        .cloned()
        .collect();
    let copies = sort_copies(profile, &outside, &file, true, Cleanup::Done);
    Ok(Forgotten {
        removed: in_file || in_leftovers || pruned,
        remaining,
        copies,
        confirmed: commit == Commit::Confirmed,
    })
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

pub struct Verified {
    pub profile: String,
    pub backend: String,
    pub credential: StoredCredential,
    pub instance: String,
    pub username: Option<String>,
    pub auth_type: AuthType,
    /// The notice for a credential read from a `file` marker, which an
    /// earlier version may have written without the user choosing plaintext.
    pub plaintext_notice: Option<String>,
    /// When the profile is in the DPAPI store and its config section holds
    /// a plaintext secret the store lacks, which `forget-plaintext` keeps:
    /// what that means and the two ways out of it.
    pub newer_plaintext: Option<String>,
}

/// The refusal for a profile whose secret is a legacy inline `password` or
/// `token` field, which is not a stored sign-in to verify.
fn legacy_unverifiable(profile: &str, section: &ProfileConfig, auth_type: AuthType) -> ApiError {
    let next = legacy_remedy(
        profile,
        section,
        section,
        auth_type,
        dpapi::is_dpapi_platform(),
    );
    ApiError::InvalidInput(format!(
        "profile {profile} keeps a legacy plaintext credential in the config file (legacy-config), which is not a stored sign-in to verify; {next}"
    ))
}

/// The command that moves a legacy plaintext credential, read as
/// `auth_type`, into the platform's secure store. `auth migrate` reads the
/// values the section saves, so where the command used others (from the
/// environment or a flag, or in place of a saved method it cannot read) the
/// remedy is a sign-in, which on a DPAPI platform stores the credential there.
fn legacy_remedy(
    profile: &str,
    saved: &ProfileConfig,
    used: &ProfileConfig,
    auth_type: AuthType,
    dpapi_platform: bool,
) -> String {
    let migrates = resumes(saved, used, auth_type)
        && auth_type_of(saved).is_ok_and(|method| method.as_str() == auth_type.as_str());
    if dpapi_platform && migrates {
        format!(
            "run `servicenow auth migrate {}` to move it to the DPAPI store",
            profile_option(profile)
        )
    } else if dpapi_platform {
        format!(
            "run `{}` to store it in the DPAPI store",
            legacy_login(profile, saved, used, auth_type)
        )
    } else {
        format!(
            "run `{}` to store it in the OS keychain",
            legacy_login(profile, saved, used, auth_type)
        )
    }
}

/// The sign-in for a legacy profile that authenticates as `auth_type` with
/// the values in `used`. Where resuming the `saved` section signs in with
/// them, the command resumes it: `auth login` resumes the saved `auth_type`
/// and detects one from the instance when none is saved, so it names the
/// method unless the saved one already is it (earlier versions saved none
/// and read the credential as basic, and `SERVICENOW_AUTH_TYPE` overrides
/// the saved one). Otherwise, or where the sign-in would reject the saved
/// redirect URI it resumes, it names every value the sign-in needs.
fn legacy_login(
    profile: &str,
    saved: &ProfileConfig,
    used: &ProfileConfig,
    auth_type: AuthType,
) -> String {
    if !resumes(saved, used, auth_type) || !resumes_redirect(saved, auth_type) {
        return sign_in_command_as(profile, &used.trimmed(), auth_type, None);
    }
    let login = login_command(profile);
    // A blank or unknown saved method parses as none, which names one too.
    let saved = saved
        .auth_type
        .as_deref()
        .and_then(|saved| saved.parse::<AuthType>().ok());
    if saved.is_some_and(|saved| saved.as_str() == auth_type.as_str()) {
        login
    } else {
        format!("{login} --method={}", auth_type.as_str())
    }
}

/// Whether an `auth login` as `auth_type` resuming the `saved` section
/// may reuse the redirect URI it saves: one it reads as unset, or a loopback
/// redirect it accepts and can print in its authorization URL, without
/// userinfo, a query or a fragment that may hold a secret. A token already
/// issued works without it, so a profile can hold one the sign-in rejects.
fn resumes_redirect(saved: &ProfileConfig, auth_type: AuthType) -> bool {
    !matches!(auth_type, AuthType::OAuth)
        || saved
            .trimmed()
            .redirect_uri
            .is_none_or(|uri| echoable_redirect(&uri))
}

/// Whether `auth login` resuming the `saved` section signs in with the
/// values `used`: the same instance, and the same username or client ID
/// where `auth_type` binds one. A bound value the section does not save is
/// never resumed, and `auth migrate` refuses such a section.
fn resumes(saved: &ProfileConfig, used: &ProfileConfig, auth_type: AuthType) -> bool {
    let (saved, used) = (saved.trimmed(), used.trimmed());
    let instance =
        |section: &ProfileConfig| section.instance.as_deref().map(normalize_instance)?.ok();
    instance(&saved).is_some_and(|saved_instance| instance(&used) == Some(saved_instance))
        && match auth_type {
            AuthType::Basic => saved.username.is_some() && saved.username == used.username,
            AuthType::OAuth => saved.client_id.is_some() && saved.client_id == used.client_id,
            AuthType::Browser | AuthType::Bearer => true,
        }
}

/// The notice for a command that authenticated as `auth_type` with a legacy
/// plaintext credential that the `saved` section keeps in `config`: an
/// inline field, or the `file` marker. `used` is the section with the
/// instance and username the command used, from the environment or a flag
/// where those override it. Earlier versions wrote the `file` marker both for
/// `--insecure-storage` and when no keychain was available, so outside the
/// DPAPI platforms, which migrate it, the notice also names the command that
/// records plaintext as a choice.
pub fn legacy_plaintext_notice(
    profile: &str,
    saved: &ProfileConfig,
    used: &ProfileConfig,
    auth_type: AuthType,
    config: &Path,
    dpapi_platform: bool,
) -> String {
    let marked_file = saved.credential_store.as_deref() == Some("file");
    let keep = if marked_file && !dpapi_platform {
        format!(
            ", or `{} --credential-store plaintext` to keep it in plaintext on purpose",
            legacy_login(profile, saved, used, auth_type)
        )
    } else {
        String::new()
    };
    format!(
        "profile {profile} reads a plaintext copy of its credential from {}; {}{keep}",
        one_line(config),
        legacy_remedy(profile, saved, used, auth_type, dpapi_platform)
    )
}

/// The notice for a profile that authenticates as `auth_type` from the DPAPI
/// store, holding `stored`, from the plaintext that remains for it: `None`
/// when none does. `forget-plaintext` clears what `clear_superseded` clears
/// and keeps the legacy fields this sign-in does not use, so those are named
/// apart. A plaintext secret the store lacks is one `forget-plaintext`
/// refuses to remove, so the notice leads to storing it instead. Saved
/// settings the `record` was not made for, which the environment can
/// override, fail `verify` and `forget-plaintext`, so while plaintext remains
/// the notice leads to `verify`, whose error says what is wrong with them.
pub(crate) fn dpapi_plaintext_notice(
    profile: &str,
    section: &ProfileConfig,
    file: &RawConfig,
    record: &Enrollment,
    auth_type: AuthType,
    stored: &StoredCredential,
) -> Option<String> {
    // Read as `verify` and `forget-plaintext` read them.
    let section = &section.trimmed();
    let config = config_path();
    let newer = holds_newer_plaintext(section, auth_type, stored);
    let (in_file, unused) = section.clone().clear_superseded(auth_type);
    let paths: Vec<_> = locations(profile, file)
        .into_iter()
        .filter(|path| in_file || *path != config)
        .collect();
    let copies = sort_copies(profile, &paths, file, true, Cleanup::Pending);
    // A newer plaintext is in the config file, which is among the held copies.
    let held = copies.holds() || !unused.is_empty();
    if (held || !copies.is_empty()) && check_saved(profile, section, record).is_err() {
        return Some(format!(
            "profile {profile} is in the DPAPI store and plaintext {} for it, but its saved settings differ from the ones its stored sign-in was made for; run `servicenow auth verify {}` for the details",
            if held { "remains" } else { "may remain" },
            profile_option(profile)
        ));
    }
    if newer {
        return Some(newer_plaintext_notice(profile, section, auth_type, file));
    }
    remaining_plaintext_notice(profile, &copies, &config, &unused)
}

/// The notice for a profile in the DPAPI store, signing in as `auth_type`
/// with `section`, whose plaintext credential in `config` differs from the
/// stored one.
fn newer_plaintext_notice(
    profile: &str,
    section: &ProfileConfig,
    auth_type: AuthType,
    file: &RawConfig,
) -> String {
    format!(
        "profile {profile} is in the DPAPI store, but {}",
        newer_plaintext_steps(profile, section, auth_type, file)
    )
}

/// What a plaintext credential in the config file that differs from the
/// stored one means, and the two ways out of it, then the other places
/// plaintext remains, which the cleanup clears once that is settled. The
/// sign-in that stores it keeps the method `auth_type` and the values
/// `section` saves, as the sign-in a legacy credential's notice names does.
fn newer_plaintext_steps(
    profile: &str,
    section: &ProfileConfig,
    auth_type: AuthType,
    file: &RawConfig,
) -> String {
    let config = config_path();
    let mut steps = format!(
        "the plaintext credential in {config} differs from the stored one, so `forget-plaintext` keeps it; run `{} --credential-store dpapi` to store it, or delete it from {config} by hand to keep the stored one",
        legacy_login(profile, section, section, auth_type),
        config = one_line(&config)
    );
    let others: Vec<_> = locations(profile, file)
        .into_iter()
        .filter(|path| *path != config)
        .collect();
    let others = sort_copies(profile, &others, file, true, Cleanup::Pending);
    if others.removable() {
        steps.push_str(&format!(
            "; {}, so after that, {}",
            others.describe("a plaintext copy of the credential also"),
            others.cleanup_steps(profile)
        ));
    }
    if let Some(by_hand) = others.by_hand() {
        steps.push_str(&format!("; {by_hand}"));
    }
    steps
}

/// The notice for a command that authenticated from the DPAPI store while
/// plaintext remains: copies of the credential `forget-plaintext` removes,
/// legacy fields in `config` the profile's sign-in does not use (`unused`),
/// which it keeps, so the user decides whether they still need them, and the
/// plaintext it leaves elsewhere, which the user inspects and deletes by hand.
/// `None` when none remains.
pub fn remaining_plaintext_notice(
    profile: &str,
    copies: &Copies,
    config: &Path,
    unused: &[&str],
) -> Option<String> {
    let mut steps = Vec::new();
    if copies.removable() {
        let mut step = format!(
            "{}; {}",
            copies.describe("a plaintext copy of its credential"),
            copies.cleanup_steps(profile)
        );
        if !unused.is_empty() {
            let (fields, pronoun) = unused_fields(unused);
            step.push_str(&format!(
                ", and delete {fields}, from {} by hand if you no longer need {pronoun}",
                one_line(config)
            ));
        }
        steps.push(step);
    } else if !unused.is_empty() {
        steps.push(unused_fields_advice(config, unused));
    }
    steps.extend(copies.by_hand());
    (!steps.is_empty()).then(|| {
        format!(
            "profile {profile} is in the DPAPI store, but {}",
            steps.join("; ")
        )
    })
}

/// That `config` still holds the legacy `unused` fields, which `forget-plaintext`
/// keeps, and to delete them by hand if they are no longer needed.
pub fn unused_fields_advice(config: &Path, unused: &[&str]) -> String {
    let (fields, pronoun) = unused_fields(unused);
    format!(
        "{} still holds {fields}; delete {pronoun} by hand if you no longer need {pronoun}",
        one_line(config)
    )
}

/// The legacy `unused` fields, which the sign-in does not use and
/// `forget-plaintext` keeps, for a message, with the pronoun for them.
fn unused_fields(unused: &[&str]) -> (String, &'static str) {
    let fields = unused
        .iter()
        .map(|field| format!("`{field}`"))
        .collect::<Vec<_>>()
        .join(" and ");
    let (noun, pronoun) = if unused.len() == 1 {
        ("field", "it")
    } else {
        ("fields", "them")
    };
    (
        format!(
            "the legacy {fields} {noun}, which its sign-in does not use and `forget-plaintext` keeps"
        ),
        pronoun,
    )
}

/// The plaintext at `paths`, as [`locations`] lists them for `profile`, split
/// as `forget-plaintext` treats it: the copies of the credential, which it
/// removes, and the legacy fields of the config file the profile's sign-in
/// does not use, which it keeps. `forget-plaintext` clears the field of the
/// saved method. Without an enrollment record the commands read the field
/// of the method `SERVICENOW_AUTH_TYPE` makes them use, so that one is a
/// copy too; with one they refuse a different method and read neither. The
/// config file is a copy where a method that decides cannot be read.
pub fn remaining_plaintext(
    profile: &str,
    paths: &[PathBuf],
) -> Result<(Copies, Vec<&'static str>), ApiError> {
    let pair = load_pair()?;
    let recorded = recorded(&pair, profile);
    let section = pair.file.section(profile);
    let (in_file, unused) = match (section, credential_methods(section, recorded)) {
        (Some(section), Some(methods)) => {
            let mut section = section.trimmed();
            methods
                .into_iter()
                .fold((false, Vec::new()), |(held, _), method| {
                    let (cleared, unused) = section.clear_superseded(method);
                    (held || cleared, unused)
                })
        }
        _ => (true, Vec::new()),
    };
    let config = config_path();
    let copies: Vec<_> = paths
        .iter()
        .filter(|path| in_file || **path != config)
        .cloned()
        .collect();
    Ok((
        sort_copies(profile, &copies, &pair.file, recorded, Cleanup::Pending),
        unused,
    ))
}

/// The plaintext of a profile, for a message, sorted by what clears it: the
/// copies `forget-plaintext` cleans up (`cleanup`), and the leftover copies a
/// cleanup that has run kept, which the user inspects and deletes by hand
/// (`by_hand`). Some places hold a copy of the credential, some hold other
/// plaintext, and some only may hold it, such as a file that cannot be read
/// or parsed, or the config directory when it cannot be listed (`unlisted`),
/// which hides its copies from the cleanup. `leftover` says whether a leftover
/// copy is among the ones to clean up, which `forget-plaintext` may keep.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Copies {
    cleanup: Places,
    by_hand: Places,
    unlisted: bool,
    leftover: bool,
}

/// Places that hold a copy of the credential, places that hold other
/// plaintext, and places that may hold plaintext.
#[derive(Debug, Default, PartialEq, Eq)]
struct Places {
    held: Vec<PathBuf>,
    other: Vec<PathBuf>,
    possible: Vec<PathBuf>,
}

impl Places {
    fn is_empty(&self) -> bool {
        self.held.is_empty() && self.other.is_empty() && self.possible.is_empty()
    }

    fn len(&self) -> usize {
        self.held.len() + self.other.len() + self.possible.len()
    }
}

/// Whether a cleanup has run, so the leftover copies that remain are the
/// ones it kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cleanup {
    Pending,
    Done,
}

/// `paths`, as [`locations`] lists them for `profile` from `file`, sorted as
/// [`Copies`] says, by what each holds: the config file and a copy holding
/// the credential its commands read (see [`credential_methods`]; `recorded`
/// says whether the profile has an enrollment record) hold a copy of it, and
/// a copy holding only other secrets holds other plaintext.
///
/// What `forget-plaintext` keeps of a leftover depends on the credential it
/// reads from the store, so before a cleanup every copy is one to clean up:
/// the cleanup names what it keeps. After one (`Cleanup::Done`), a leftover
/// that remains is one it kept, which goes by hand.
fn sort_copies(
    profile: &str,
    paths: &[PathBuf],
    file: &RawConfig,
    recorded: bool,
    cleanup: Cleanup,
) -> Copies {
    let config = config_path();
    let section = file.section(profile).map(ProfileConfig::trimmed);
    let methods = credential_methods(section.as_ref(), recorded);
    let mut copies = Copies::default();
    for path in paths {
        if *path == config {
            copies.cleanup.held.push(path.clone());
            continue;
        }
        if Some(path.as_path()) == config.parent() {
            copies.cleanup.possible.push(path.clone());
            copies.unlisted = true;
            continue;
        }
        let raw = match read_regular(path) {
            Ok(Some(content)) => toml::from_str::<RawConfig>(&content).ok(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(None) | Err(_) => None,
        };
        let leftover = path
            .file_name()
            .is_some_and(|name| is_named_temp(&name.to_string_lossy()));
        // No command removes a leftover it cannot read or parse, so one is
        // left to the user from the start.
        let places = if leftover && (cleanup == Cleanup::Done || raw.is_none()) {
            &mut copies.by_hand
        } else {
            copies.leftover |= leftover;
            &mut copies.cleanup
        };
        let list = match raw {
            Some(raw)
                if raw
                    .section(profile)
                    .is_some_and(|section| holds_credential(section, methods.as_deref())) =>
            {
                &mut places.held
            }
            Some(_) => &mut places.other,
            None => &mut places.possible,
        };
        list.push(path.clone());
    }
    copies
}

impl Copies {
    /// The plaintext at `paths`, sorted without reading the configuration:
    /// the config file holds a copy of the credential, and any other place
    /// may. For a message where the configuration could not be read.
    pub fn unsorted(paths: &[PathBuf]) -> Self {
        let config = config_path();
        let (held, possible): (Vec<_>, Vec<_>) =
            paths.iter().cloned().partition(|path| *path == config);
        let unlisted = possible
            .iter()
            .any(|path| Some(path.as_path()) == config.parent());
        let leftover = possible.iter().any(|path| {
            path.file_name()
                .is_some_and(|name| is_named_temp(&name.to_string_lossy()))
        });
        Self {
            cleanup: Places {
                held,
                other: Vec::new(),
                possible,
            },
            by_hand: Places::default(),
            unlisted,
            leftover,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.cleanup.is_empty() && self.by_hand.is_empty()
    }

    /// Whether there are copies `forget-plaintext` cleans up.
    pub fn removable(&self) -> bool {
        !self.cleanup.is_empty()
    }

    /// Whether some place is known to hold plaintext.
    fn holds(&self) -> bool {
        let Places { held, other, .. } = &self.cleanup;
        !held.is_empty()
            || !other.is_empty()
            || !self.by_hand.held.is_empty()
            || !self.by_hand.other.is_empty()
    }

    /// Where the plaintext `forget-plaintext` cleans up is, after `lead`, the
    /// words for a copy of the credential (`a plaintext copy of its
    /// credential`): `{lead} remains in A`, `{lead} may remain in C`, or
    /// `{lead} remains in A and may remain in C`, then `, and other plaintext
    /// remains in B`; or `plaintext remains in B` when no place may hold a
    /// copy of the credential. When the config directory cannot be listed,
    /// the step that lets the cleanup find its copies follows: [`locations`]
    /// lists that directory only in place of its staged copies and leftovers,
    /// so it ends the list. A capital in `lead` starts the text.
    pub fn describe(&self, lead: &str) -> String {
        let Places {
            held,
            other,
            possible,
        } = &self.cleanup;
        let credential = match (held.is_empty(), possible.is_empty()) {
            (true, true) => None,
            (false, true) => Some(format!("remains in {}", join_paths(held))),
            (true, false) => Some(format!("may remain in {}", join_paths(possible))),
            (false, false) => Some(format!(
                "remains in {} and may remain in {}",
                join_paths(held),
                join_paths(possible)
            )),
        };
        let mut text = match (credential, other.is_empty()) {
            (Some(credential), true) => format!("{lead} {credential}"),
            (Some(credential), false) => format!(
                "{lead} {credential}, and other plaintext remains in {}",
                join_paths(other)
            ),
            (None, false) => {
                let capital = lead.starts_with(|c: char| c.is_uppercase());
                format!(
                    "{}laintext remains in {}",
                    if capital { "P" } else { "p" },
                    join_paths(other)
                )
            }
            (None, true) => format!("{lead} remains nowhere"),
        };
        if self.unlisted {
            text.push_str(
                " (a directory that cannot be listed: make it readable so they can be found)",
            );
        }
        text
    }

    /// The step that cleans up the plaintext: `verify`, then
    /// `forget-plaintext`, which, when a leftover copy is among the places,
    /// keeps and names one that holds a secret the config file lacks or that
    /// it cannot read.
    pub fn cleanup_steps(&self, profile: &str) -> String {
        format!("run {}", self.cleanup_commands(profile, None))
    }

    /// `servicenow auth verify`, or `first` when given, then
    /// `servicenow auth forget-plaintext`, with the note on the leftover
    /// copies it keeps.
    pub fn cleanup_commands(&self, profile: &str, first: Option<&str>) -> String {
        let option = profile_option(profile);
        let first = first.map_or_else(
            || format!("`servicenow auth verify {option}`"),
            str::to_string,
        );
        let keeps = if self.leftover {
            ", which keeps and names a leftover copy that holds a secret the config lacks"
        } else {
            ""
        };
        format!("{first}, then run `servicenow auth forget-plaintext {option}`{keeps}")
    }

    /// The plaintext a cleanup kept, and the step: `A holds plaintext, so
    /// inspect it and delete it by hand`. `None` when there is none.
    pub fn by_hand(&self) -> Option<String> {
        if self.by_hand.is_empty() {
            return None;
        }
        let holding: Vec<_> = self
            .by_hand
            .held
            .iter()
            .chain(&self.by_hand.other)
            .cloned()
            .collect();
        let one = |paths: &[PathBuf], verb: &str| {
            let verb = match (verb, paths.len()) {
                ("hold", 1) => "holds",
                ("hold", _) => "hold",
                (_, _) => "may hold",
            };
            format!("{} {verb} plaintext", join_paths(paths))
        };
        let places = match (holding.is_empty(), self.by_hand.possible.is_empty()) {
            (false, true) => one(&holding, "hold"),
            (true, false) => one(&self.by_hand.possible, "may"),
            _ => format!(
                "{} and {}",
                one(&holding, "hold"),
                one(&self.by_hand.possible, "may")
            ),
        };
        let pronoun = if self.by_hand.len() == 1 {
            "it"
        } else {
            "them"
        };
        Some(format!(
            "{places}, so inspect {pronoun} and delete {pronoun} by hand"
        ))
    }

    /// Everything that remains, for a summary: `a plaintext copy of the
    /// credential remains in A`, the plaintext to delete by hand, or both.
    pub fn summary(&self) -> String {
        let cleanup = self
            .removable()
            .then(|| self.describe("a plaintext copy of the credential"));
        cleanup
            .into_iter()
            .chain(self.by_hand())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn join_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| one_line(path))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `path` for a one-line message: a control character a path may hold, such
/// as a newline, is shown escaped, so it cannot split the line.
fn one_line(path: &Path) -> String {
    path.display()
        .to_string()
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The instance `profile` saves in its `section`. A stored sign-in is bound
/// to the profile's own instance, so one that records none has nothing to
/// check it against.
fn saved_instance(profile: &str, section: &ProfileConfig) -> Result<String, ApiError> {
    match &section.instance {
        Some(instance) => Ok(instance.clone()),
        None => Err(ApiError::InvalidInput(format!(
            "profile {profile} records no instance; run `{}` to sign in",
            sign_in_command(profile, section, section.credential_store.as_deref())?
        ))),
    }
}

/// Refuses the settings `profile` saves in its `section` unless they are the
/// ones the stored sign-in its `record` addresses was made for, as `verify`
/// does before it reads the stored sign-in: the commands without an
/// environment override sign in with them.
fn check_saved(
    profile: &str,
    section: &ProfileConfig,
    record: &Enrollment,
) -> Result<(), ApiError> {
    record.check_effective(
        profile,
        &saved_instance(profile, section)?,
        auth_type_of(section)?,
        section.username.as_deref(),
        section.client_id.as_deref(),
    )
}

/// Reads the profile's own stored credential, ignoring environment secrets,
/// overrides and legacy fields, and checks it parses, has the profile's kind
/// and belongs to the recorded binding.
pub fn verify(profile: &str) -> Result<Verified, ApiError> {
    validate_profile_name(profile)?;
    let pair = load_pair()?;
    let section = pair
        .file
        .section(profile)
        .ok_or_else(|| ApiError::NotFound(format!("config profile '{profile}'")))?
        .trimmed();
    let instance = saved_instance(profile, &section)?;
    let auth_type = auth_type_of(&section)?;
    let username = section.username.clone();
    let client_id = section.client_id.clone();
    let state = pair.records.state(profile);
    let enrollment = match &state {
        RecordState::Valid(record) => Some(record.clone()),
        RecordState::Absent | RecordState::Unreadable(_) => None,
    };
    let (credential, backend) = match state {
        RecordState::Valid(record) => {
            let (credential, _, _) = read_enrolled(
                profile,
                &record,
                &instance,
                auth_type,
                username.as_deref(),
                client_id.as_deref(),
            )?;
            (credential, record.backend.clone())
        }
        RecordState::Unreadable(reason) => {
            return Err(ApiError::InvalidInput(format!(
                "the enrollment record for {profile} is unreadable ({reason}); run `{}`",
                login_command(profile)
            )));
        }
        RecordState::Absent => match section.credential_store.as_deref() {
            Some("keyring") => (credentials::load(profile)?, "os-keychain".to_string()),
            Some("file" | "plaintext") => (
                section
                    .credential
                    .clone()
                    .ok_or_else(|| not_signed_in(profile))?,
                "config-file".to_string(),
            ),
            Some("dpapi") => return Err(not_signed_in(profile)),
            Some(other) => return Err(unknown_marker(profile, other)),
            None if section.legacy_secret(auth_type).is_some() => {
                return Err(legacy_unverifiable(profile, &section, auth_type));
            }
            None => return Err(not_signed_in(profile)),
        },
    };
    if kind_of(&credential) != auth_type.as_str() {
        return Err(ApiError::InvalidInput(format!(
            "the stored sign-in for {profile} is a {} sign-in but the profile uses {}; run `{}`",
            kind_of(&credential),
            auth_type.as_str(),
            login_command(profile)
        )));
    }
    // As for any command that authenticates: plaintext the user never chose,
    // read from the `file` marker or left over beside the DPAPI store.
    let plaintext_notice = if let Some(record) = &enrollment {
        dpapi_plaintext_notice(
            profile,
            &section,
            &pair.file,
            record,
            auth_type,
            &credential,
        )
    } else if backend == "config-file" && section.credential_store.as_deref() == Some("file") {
        Some(legacy_plaintext_notice(
            profile,
            &section,
            &section,
            auth_type,
            &config_path(),
            dpapi::is_dpapi_platform(),
        ))
    } else {
        None
    };
    let newer_plaintext = (enrollment.is_some()
        && holds_newer_plaintext(&section, auth_type, &credential))
    .then(|| newer_plaintext_steps(profile, &section, auth_type, &pair.file));
    Ok(Verified {
        profile: profile.into(),
        backend,
        credential,
        instance,
        username,
        auth_type,
        plaintext_notice,
        newer_plaintext,
    })
}

// ---------------------------------------------------------------------------
// Migration
// ---------------------------------------------------------------------------

/// Details a `LegacySource` cannot pass through the crate's error type.
#[derive(Default)]
struct Details {
    missing: Option<&'static str>,
    error: Option<ApiError>,
}

struct ConfigSource<'a> {
    profile: &'a str,
    identity: &'a Identity,
    guid: Option<&'a DistroGuid>,
    details: &'a RefCell<Details>,
}

struct ConfigSession<'a> {
    source: &'a ConfigSource<'a>,
    lock: ConfigLock,
}

impl ConfigSource<'_> {
    /// The binding and legacy credential a pair yields, or why there is none.
    fn candidate(&self, pair: &Pair) -> Result<Option<(Binding, StoredCredential)>, ApiError> {
        if !matches!(pair.records.state(self.profile), RecordState::Absent) {
            return Ok(None);
        }
        let Some(section) = pair.file.section(self.profile).map(ProfileConfig::trimmed) else {
            return Ok(None);
        };
        let section = &section;
        let auth_type = auth_type_of(section)?;
        let credential = if let Some(secret) = section.legacy_secret(auth_type) {
            legacy_credential(auth_type, secret)
        } else if section.credential_store.as_deref() == Some("file") {
            section.credential.clone()
        } else {
            None
        };
        let Some(credential) = credential else {
            return Ok(None);
        };
        let missing = if section.instance.is_none() {
            Some("instance")
        } else if matches!(auth_type, AuthType::Basic) && section.username.is_none() {
            Some("username")
        } else if matches!(auth_type, AuthType::OAuth) && section.client_id.is_none() {
            Some("client_id")
        } else {
            None
        };
        if let Some(field) = missing {
            self.details.borrow_mut().missing = Some(field);
            return Ok(None);
        }
        if kind_of(&credential) != auth_type.as_str() {
            return Err(ApiError::InvalidInput(format!(
                "the saved credential of profile {} is not a {} credential; run `{}`",
                self.profile,
                auth_type.as_str(),
                login_command(self.profile)
            )));
        }
        let enrollment = enrollment_for(section, self.identity, self.guid)?;
        Ok(Some((enrollment.binding(self.profile)?, credential)))
    }

    fn fail(&self, error: ApiError, kind: ErrorKind) -> Error {
        let detail = error.to_string();
        self.details.borrow_mut().error = Some(error);
        Error::new(kind, detail)
    }
}

impl dpapi_store::LegacySource for ConfigSource<'_> {
    fn lock(
        &mut self,
        wait: Duration,
    ) -> dpapi_store::Result<Box<dyn dpapi_store::SourceSession + '_>> {
        let source: &ConfigSource<'_> = self;
        match ConfigLock::acquire_within(wait.min(Duration::from_secs(10))) {
            Ok(lock) => Ok(Box::new(ConfigSession { source, lock })),
            Err(error) => {
                let kind = if is_lock_timeout(&error) {
                    ErrorKind::LockTimeout
                } else {
                    ErrorKind::Io
                };
                Err(source.fail(error, kind))
            }
        }
    }

    fn location(&self) -> Vec<PathBuf> {
        vec![config_path()]
    }
}

impl dpapi_store::SourceSession for ConfigSession<'_> {
    fn read(&mut self) -> dpapi_store::Result<Option<Snapshot>> {
        let source = self.source;
        let pair = load_pair_locked(&self.lock).map_err(|e| source.fail(e, ErrorKind::Io))?;
        let candidate = source
            .candidate(&pair)
            .map_err(|e| source.fail(e, ErrorKind::Io))?;
        let Some((binding, credential)) = candidate else {
            return Ok(None);
        };
        let bytes =
            credential_bytes(&credential).map_err(|e| source.fail(e, ErrorKind::TooLarge))?;
        Ok(Some(Snapshot {
            secret: bytes,
            binding,
            eligible: true,
        }))
    }

    fn commit(&mut self, _snapshot: &Snapshot, binding: &Binding) -> dpapi_store::Result<Commit> {
        let source = self.source;
        let mut records = Records::load().map_err(|e| source.fail(e, ErrorKind::Io))?;
        records
            .set(source.profile, &Enrollment::from_binding(binding))
            .map_err(|e| source.fail(e, ErrorKind::Io))?;
        records
            .save(&self.lock)
            .map_err(|e| source.fail(e, ErrorKind::Io))
    }
}

/// The warning for an entry delete that failed. With an unknown outcome the
/// delete may have been applied, so the entry only may remain.
fn entry_left(error: &Error) -> String {
    let verb = if error.kind() == ErrorKind::OutcomeUnknown {
        "may remain"
    } else {
        "remains"
    };
    format!("an encrypted entry {verb} in the DPAPI store, inside the at-rest guarantee ({error})")
}

/// The command that moves a profile's credential into the DPAPI store by
/// signing in again, for a terminal or a pipe.
pub fn dpapi_login_advice(profile: &str) -> String {
    format!(
        "`{} --credential-store dpapi` to move it to the DPAPI store (add `--secret-stdin` to pipe the secret when not at a terminal)",
        login_command(profile)
    )
}

/// Whether `profile` keeps its credential in the config file by choice (the
/// `plaintext` store), which migration leaves alone.
pub fn keeps_plaintext(profile: &str) -> Result<bool, ApiError> {
    Ok(load_pair()?.file.section(profile).is_some_and(|section| {
        section.credential_store.as_deref() == Some("plaintext") && section.credential.is_some()
    }))
}

/// How a migration ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Migrated {
    /// The credential is now enrolled; plaintext remains at `remaining`,
    /// sorted as `copies`.
    Done {
        remaining: Vec<PathBuf>,
        copies: Copies,
    },
    /// The enrollment record is written but not confirmed on disk; plaintext
    /// remains at `remaining`, sorted as `copies`.
    NotConfirmed {
        remaining: Vec<PathBuf>,
        copies: Copies,
    },
    /// Nothing was left to move. `enrolled` says whether the profile has a
    /// valid enrollment record of this Windows user, which `forget-plaintext`
    /// needs before it removes a remaining plaintext copy.
    NothingToMigrate { enrolled: bool },
    /// The profile records no `field`, so it cannot be enrolled by migration.
    Incomplete(&'static str),
}

/// The advice printed after a successful migration: the plaintext that
/// remains, and the steps of the `forget-plaintext` cleanup.
pub fn migration_advice(profile: &str, remaining: &Copies) -> String {
    let cleanup = remaining.removable().then(|| {
        format!(
            "{}; {}.",
            remaining.describe("A plaintext copy"),
            remaining.cleanup_steps(profile)
        )
    });
    // It starts with a path.
    let by_hand = remaining.by_hand().map(|steps| format!("{steps}."));
    std::iter::once("this secret is now in the Windows DPAPI store.".to_string())
        .chain(cleanup)
        .chain(by_hand)
        .chain(std::iter::once(
            "Older backups may still hold it, so rotate it.".to_string(),
        ))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The advice printed when the enrollment record is saved but not confirmed
/// on disk. Running the migration again finds the record and does nothing, so
/// the advice is to check the entry; the plaintext copies stay until then.
pub fn unconfirmed_migration_advice(profile: &str, remaining: &Copies) -> String {
    format!(
        "the enrollment record is saved but not confirmed on disk; a power loss now could undo the migration. {}",
        migration_advice(profile, remaining)
    )
}

/// The places a plaintext copy of `profile`'s credential remains, read from
/// the config file and the leftovers on disk now.
pub fn plaintext_locations(profile: &str) -> Result<Vec<PathBuf>, ApiError> {
    let pair = load_pair()?;
    Ok(locations(profile, &pair.file))
}

/// The plaintext that remains after a migration, and how it is sorted. The
/// migration stored the plaintext credential of the config file, so that is
/// what `forget-plaintext` compares the copies against.
fn migrated_copies(profile: &str) -> Result<(Vec<PathBuf>, Copies), ApiError> {
    let pair = load_pair()?;
    let remaining = locations(profile, &pair.file);
    let copies = sort_copies(
        profile,
        &remaining,
        &pair.file,
        recorded(&pair, profile),
        Cleanup::Pending,
    );
    Ok((remaining, copies))
}

/// Whether `profile` has an enrollment record, readable or not.
fn recorded(pair: &Pair, profile: &str) -> bool {
    !matches!(pair.records.state(profile), RecordState::Absent)
}

fn migration_error(error: &Error, details: &RefCell<Details>) -> ApiError {
    if let Some(detail) = details.borrow_mut().error.take() {
        return detail;
    }
    store_error(error)
}

/// Moves a profile's legacy plaintext credential into the DPAPI store.
pub fn migrate(profile: &str) -> Result<Migrated, ApiError> {
    validate_profile_name(profile)?;
    let store = open_store()?;
    let guid = dpapi::preflight(&store)?;
    let identity = Identity::of(&store);
    let details = RefCell::new(Details::default());
    let make = || ConfigSource {
        profile,
        identity: &identity,
        guid: guid.as_ref(),
        details: &details,
    };
    let selector = make();
    let mut source = make();
    let outcome = store
        .migrate_profile(&mut source, Duration::from_secs(90), || {
            let pair = load_pair().map_err(|e| source_fail(&details, e))?;
            selector
                .candidate(&pair)
                .map(|found| found.map(|(binding, _)| binding))
                .map_err(|e| source_fail(&details, e))
        })
        .map_err(|error| migration_error(&error, &details))?;
    match outcome {
        Migration::Migrated(Commit::Confirmed) | Migration::AlreadyPresent(Commit::Confirmed) => {
            let (remaining, copies) = migrated_copies(profile)?;
            Ok(Migrated::Done { remaining, copies })
        }
        Migration::Migrated(Commit::NotConfirmed)
        | Migration::AlreadyPresent(Commit::NotConfirmed) => {
            let (remaining, copies) = migrated_copies(profile)?;
            Ok(Migrated::NotConfirmed { remaining, copies })
        }
        Migration::Conflict => Err(ApiError::Other(format!(
            "the DPAPI store already holds a different credential for {profile}; run `{}`",
            login_command(profile)
        ))),
        Migration::NothingToMigrate => Ok(match details.borrow().missing {
            Some(field) => Migrated::Incomplete(field),
            None => Migrated::NothingToMigrate {
                enrolled: matches!(
                    prior_of(profile, &load_pair()?, Some(&identity)),
                    Prior::Own(..)
                ),
            },
        }),
        Migration::BindingChanged => Err(ApiError::Other(
            "the profile changed during migration; retry in a moment".into(),
        )),
        Migration::Interrupted(reason) => Err(ApiError::Other(format!(
            "migration was interrupted ({reason}); retry in a moment"
        ))),
    }
}

fn source_fail(details: &RefCell<Details>, error: ApiError) -> Error {
    let detail = error.to_string();
    details.borrow_mut().error = Some(error);
    Error::new(ErrorKind::Io, detail)
}

/// The migration the first credential load on a DPAPI platform runs, and
/// what it did.
pub fn migrate_automatically(profile: &str) -> Result<AutoMigrated, ApiError> {
    Ok(match migrate(profile)? {
        Migrated::Done { copies, .. } => {
            eprintln!("{}", migration_advice(profile, &copies));
            AutoMigrated::Advised
        }
        Migrated::NotConfirmed { copies, .. } => {
            eprintln!("{}", unconfirmed_migration_advice(profile, &copies));
            AutoMigrated::Advised
        }
        Migrated::NothingToMigrate { .. } => AutoMigrated::Changed,
        Migrated::Incomplete(field) => {
            note(&format!(
                "profile {profile} records no {field}; continuing with its saved credential"
            ));
            AutoMigrated::Unchanged
        }
    })
}

/// What the automatic migration of a credential load did.
#[derive(Debug, PartialEq, Eq)]
pub enum AutoMigrated {
    /// The credential moved and the advice on its plaintext copies is printed.
    Advised,
    /// Nothing moved here, but the profile may have changed: reload it.
    Changed,
    /// The profile is as it was.
    Unchanged,
}

/// The `auth login` command that signs `profile` in again with the values
/// its section records, with a placeholder for each binding field it lacks
/// and for each value no shell reads back from one line (one holding a
/// control character).
/// It names every setting the login writes, so running it keeps them, and
/// `store` when it is one `--credential-store` accepts (not the legacy
/// `file` marker, whose credential the login moves to the default store).
fn sign_in_command(
    profile: &str,
    section: &ProfileConfig,
    store: Option<&str>,
) -> Result<String, ApiError> {
    Ok(sign_in_command_as(
        profile,
        section,
        auth_type_of(section)?,
        store,
    ))
}

/// [`sign_in_command`] for a sign-in as `auth_type`.
fn sign_in_command_as(
    profile: &str,
    section: &ProfileConfig,
    auth_type: AuthType,
    store: Option<&str>,
) -> String {
    let value = |saved: Option<&str>, placeholder: &str| {
        saved
            .filter(|word| spellable(word, cfg!(windows)))
            .map_or_else(|| placeholder.to_owned(), shell_word)
    };
    let mut command = format!(
        "{} --instance={} --method={}",
        login_command(profile),
        // An instance `auth login` would reject (one carrying credentials,
        // say) is never echoed: the placeholder stands in for it, as for any
        // value the shell cannot pass intact.
        value(
            section
                .instance
                .as_deref()
                .and_then(|instance| normalize_instance(instance).ok())
                .as_deref(),
            "<url>"
        ),
        auth_type.as_str()
    );
    match auth_type {
        AuthType::Basic => {
            command.push_str(&format!(
                " --username={}",
                value(section.username.as_deref(), "<name>")
            ));
        }
        AuthType::OAuth => {
            command.push_str(&format!(
                " --client-id={}",
                value(section.client_id.as_deref(), "<id>")
            ));
            // `auth login` given `--instance` reads no saved settings, so the
            // command carries every one it would otherwise reset.
            if let Some(scope) = section.oauth_scope.as_deref() {
                command.push_str(&format!(" --scope={}", value(Some(scope), "<scope>")));
            }
            if let Some(redirect_uri) = section.redirect_uri.as_deref() {
                command.push_str(&format!(
                    " --redirect-uri={}",
                    value(
                        Some(redirect_uri).filter(|uri| echoable_redirect(uri)),
                        "<uri>"
                    )
                ));
            }
        }
        AuthType::Browser | AuthType::Bearer => {}
    }
    if section.read_only == Some(true) {
        command.push_str(" --read-only");
    }
    if let Some(store @ ("plaintext" | "keyring" | "dpapi")) = store {
        command.push_str(&format!(" --credential-store={store}"));
    }
    command
}

/// Whether advice can echo the saved redirect URI `uri`: one the sign-in
/// accepts, holding no username, password, query or fragment. Any other may
/// hold a secret.
fn echoable_redirect(uri: &str) -> bool {
    crate::auth::loopback_redirect(uri).is_ok_and(|(url, _)| {
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

/// The `--profile` option for a command in advice. A name starting with `-`
/// is attached with `=`, since a separate word would read as an option.
pub fn profile_option(profile: &str) -> String {
    if profile.starts_with('-') {
        format!("--profile={}", shell_word(profile))
    } else {
        format!("--profile {}", shell_word(profile))
    }
}

/// `servicenow auth login` for the profile, for advice. It names the profile
/// with the option, not the positional argument: `SERVICENOW_PROFILE` also
/// sets the option, and `auth login` refuses both together.
pub fn login_command(profile: &str) -> String {
    format!("servicenow auth login {}", profile_option(profile))
}

/// Whether advice can spell out `word` for the shell it is pasted into
/// (PowerShell when `windows`). A placeholder stands in for any other value.
/// No quoting every POSIX shell reads keeps a control character on a single
/// line. Windows PowerShell 5.1 passes a native command a quoted argument
/// without escaping an embedded `"`, or a trailing `\` that then escapes the
/// closing quote, so the command would receive a different value.
fn spellable(word: &str, windows: bool) -> bool {
    !word.chars().any(char::is_control)
        && !(windows && (word.contains('"') || word.ends_with('\\')))
}

/// `word` as one word of the shell advice is pasted into: PowerShell on
/// Windows, a POSIX shell elsewhere (WSL included). Advice passes only a
/// [`spellable`] word.
fn shell_word(word: &str) -> String {
    if cfg!(windows) {
        powershell_word(word)
    } else {
        posix_word(word)
    }
}

/// `word` for a POSIX shell (sh, dash, bash, zsh): unchanged when it holds
/// only characters no shell treats specially, else single-quoted.
fn posix_word(word: &str) -> String {
    // zsh expands a word starting with `=` to a command path.
    let plain = !word.is_empty()
        && !word.starts_with('=')
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.,:/@%+=".contains(c));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// `word` for PowerShell: unchanged when it is a plain word there (one that
/// starts with a letter and holds no `,`, which makes an array), else
/// single-quoted with every kind of single quote PowerShell reads doubled.
fn powershell_word(word: &str) -> String {
    const SINGLE: &[char] = &['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'];
    let plain = word.starts_with(|c: char| c.is_ascii_alphabetic())
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.:/@%+=".contains(c));
    if plain {
        word.to_owned()
    } else {
        let mut quoted = String::from("'");
        for c in word.chars() {
            if SINGLE.contains(&c) {
                quoted.push(c);
            }
            quoted.push(c);
        }
        quoted.push('\'');
        quoted
    }
}

/// The `auth migrate` command: like the automatic migration, but an
/// incomplete profile is an error and the advice goes to the caller.
pub fn migrate_command(profile: &str) -> Result<Migrated, ApiError> {
    require_section(profile)?;
    match migrate(profile)? {
        Migrated::Incomplete(field) => {
            let pair = load_pair()?;
            let section = pair
                .file
                .section(profile)
                .ok_or_else(|| ApiError::NotFound(format!("config profile '{profile}'")))?
                .trimmed();
            Err(ApiError::InvalidInput(format!(
                "profile {profile} records no {field}; run `{}` to sign in again and store the credential in the DPAPI store",
                sign_in_command(profile, &section, Some("dpapi"))?
            )))
        }
        other => Ok(other),
    }
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

/// What `auth status` and `doctor` say about where a profile's secret lives.
pub struct Report {
    pub inside_guarantee: bool,
    /// Plaintext copies of the profile's credential that remain on disk.
    pub plaintext: Vec<PathBuf>,
    /// A browser profile directory kept between sign-ins, which holds cookies.
    pub kept_browser_profile: Option<PathBuf>,
    /// Profiles that have an enrollment record but no configuration.
    pub orphaned_records: Vec<String>,
}

/// Reports the storage state of `profile`, whose credential `backend` names.
pub fn report(profile: &str, backend: &str) -> Result<Report, ApiError> {
    let pair = load_pair()?;
    let orphaned_records = pair
        .records
        .profiles()
        .filter(|name| pair.file.section(name).is_none())
        .map(str::to_string)
        .collect();
    Ok(Report {
        inside_guarantee: matches!(backend, "wsl-dpapi" | "windows-dpapi"),
        plaintext: locations(profile, &pair.file),
        kept_browser_profile: std::env::var_os(crate::browser::BROWSER_PROFILE_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from),
        orphaned_records,
    })
}

/// The store's own diagnostics for the doctor: whether it is usable, and a
/// one-line description.
pub fn store_check() -> (bool, String) {
    let store = match open_store() {
        Ok(store) => store,
        Err(error) => return (false, error.to_string()),
    };
    let doctor = store.doctor(dpapi::TOOL);
    let detail = format!(
        "{} (inside the at-rest guarantee: {}); powershell: {}",
        doctor.backend.name(),
        if doctor.inside_guarantee { "yes" } else { "no" },
        doctor
            .powershell
            .as_ref()
            .map_or_else(|| "not used".to_string(), |path| path.display().to_string())
    );
    match dpapi::store_usable(&doctor) {
        Ok(()) => (true, detail),
        Err(reason) => (false, format!("{detail}; {reason}")),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// A section that `auth login` can resume: it saves an instance and the
    /// username a basic sign-in binds.
    fn resumable() -> ProfileConfig {
        ProfileConfig {
            instance: Some("https://dev.service-now.com".into()),
            username: Some("alice".into()),
            ..ProfileConfig::default()
        }
    }

    #[test]
    fn the_legacy_plaintext_notice_names_the_file_and_the_platform_fix() {
        let config = Path::new("/home/u/.config/servicenow/config.toml");
        let inline = ProfileConfig {
            auth_type: Some("basic".into()),
            ..resumable()
        };
        let marked = ProfileConfig {
            credential_store: Some("file".into()),
            ..inline.clone()
        };
        for section in [&inline, &marked] {
            assert_eq!(
                legacy_plaintext_notice("w", section, section, AuthType::Basic, config, true),
                "profile w reads a plaintext copy of its credential from /home/u/.config/servicenow/config.toml; \
                 run `servicenow auth migrate --profile w` to move it to the DPAPI store"
            );
        }
        assert_eq!(
            legacy_plaintext_notice("w", &inline, &inline, AuthType::Basic, config, false),
            "profile w reads a plaintext copy of its credential from /home/u/.config/servicenow/config.toml; \
             run `servicenow auth login --profile w` to store it in the OS keychain"
        );
        assert_eq!(
            legacy_plaintext_notice("w", &marked, &marked, AuthType::Basic, config, false),
            "profile w reads a plaintext copy of its credential from /home/u/.config/servicenow/config.toml; \
             run `servicenow auth login --profile w` to store it in the OS keychain, or \
             `servicenow auth login --profile w --credential-store plaintext` to keep it in plaintext on purpose"
        );
    }

    #[test]
    fn the_legacy_plaintext_notice_names_commands_that_work_for_any_profile() {
        let config = Path::new("/c/config.toml");
        // Earlier versions saved no `auth_type` and read the credential as basic.
        let untyped = ProfileConfig {
            credential_store: Some("file".into()),
            ..resumable()
        };
        // On Windows the advice is quoted for PowerShell, which quotes a word
        // that does not start with a letter.
        let w = if cfg!(windows) { "'-w'" } else { "-w" };
        assert_eq!(
            legacy_plaintext_notice("-w", &untyped, &untyped, AuthType::Basic, config, false),
            format!(
                "profile -w reads a plaintext copy of its credential from /c/config.toml; \
                 run `servicenow auth login --profile={w} --method=basic` to store it in the OS \
                 keychain, or `servicenow auth login --profile={w} --method=basic \
                 --credential-store plaintext` to keep it in plaintext on purpose"
            )
        );
        assert_eq!(
            legacy_plaintext_notice("-w", &untyped, &untyped, AuthType::Basic, config, true),
            format!(
                "profile -w reads a plaintext copy of its credential from /c/config.toml; \
                 run `servicenow auth migrate --profile={w}` to move it to the DPAPI store"
            )
        );
        assert_eq!(
            remaining_plaintext_notice(
                "-w",
                &Copies {
                    cleanup: Places {
                        held: vec![config.to_path_buf()],
                        ..Places::default()
                    },
                    ..Copies::default()
                },
                config,
                &[]
            )
            .unwrap(),
            format!(
                "profile -w is in the DPAPI store, but a plaintext copy of its credential remains \
                 in /c/config.toml; run `servicenow auth verify --profile={w}`, then run \
                 `servicenow auth forget-plaintext --profile={w}`"
            )
        );
    }

    /// A saved redirect URI the sign-in rejects (not a loopback one), or one
    /// whose userinfo, query or fragment may hold a secret the sign-in would
    /// print in its authorization URL, is never resumed: the advice names the
    /// full sign-in, with a placeholder for the redirect URI, and resumes a
    /// profile whose saved one is a plain loopback redirect.
    #[test]
    fn the_legacy_sign_in_never_resumes_a_redirect_uri_the_sign_in_rejects() {
        let section = |redirect_uri: &str| ProfileConfig {
            instance: Some("https://dev.service-now.com".into()),
            auth_type: Some("oauth".into()),
            client_id: Some("c".into()),
            redirect_uri: Some(redirect_uri.into()),
            ..ProfileConfig::default()
        };
        for uri in [
            "https://example.com/cb",
            "http://u:p4ss@127.0.0.1:9000/cb",
            "http://127.0.0.1:9000/cb?access_token=t0ken",
            "http://127.0.0.1:9000/cb#t0ken",
        ] {
            let rejected = section(uri);
            assert_eq!(
                legacy_login("w", &rejected, &rejected, AuthType::OAuth),
                "servicenow auth login --profile w --instance=https://dev.service-now.com \
                 --method=oauth --client-id=c --redirect-uri=<uri>",
                "{uri}"
            );
        }
        let accepted = section("http://127.0.0.1:9000/cb");
        assert_eq!(
            legacy_login("w", &accepted, &accepted, AuthType::OAuth),
            "servicenow auth login --profile w"
        );
    }

    /// A blank redirect URI, which the commands read as unset, is left out of
    /// the sign-in the notice names. A blank scope is named as blank, so the
    /// sign-in again requests no scope rather than the default one.
    #[test]
    fn the_legacy_sign_in_keeps_a_blank_scope_and_leaves_out_a_blank_redirect_uri() {
        let saved = ProfileConfig {
            instance: Some("https://dev.service-now.com".into()),
            auth_type: Some("oauth".into()),
            client_id: Some("c".into()),
            oauth_scope: Some(" ".into()),
            redirect_uri: Some("  ".into()),
            token: Some("t".into()),
            ..ProfileConfig::default()
        };
        let used = ProfileConfig {
            instance: Some("https://other.service-now.com".into()),
            ..saved.clone()
        };
        assert_eq!(
            legacy_plaintext_notice("w", &saved, &used, AuthType::OAuth, Path::new("/c"), false),
            "profile w reads a plaintext copy of its credential from /c; run \
             `servicenow auth login --profile w --instance=https://other.service-now.com \
             --method=oauth --client-id=c --scope=''` to store it in the OS keychain"
        );
    }

    /// A redirect URI carrying a username, password, query or fragment, or
    /// one the sign-in rejects, shows as a placeholder: the notice goes to stderr on every
    /// command, so it never echoes what may be a secret.
    #[test]
    fn the_sign_in_puts_a_placeholder_for_a_redirect_uri_that_may_hold_a_secret() {
        let command = |redirect_uri: &str| {
            let section = ProfileConfig {
                instance: Some("https://dev.service-now.com".into()),
                auth_type: Some("oauth".into()),
                client_id: Some("c".into()),
                redirect_uri: Some(redirect_uri.into()),
                ..ProfileConfig::default()
            };
            sign_in_command_as("w", &section, AuthType::OAuth, None)
        };
        for uri in [
            "http://u:pw@127.0.0.1:9000/cb",
            "http://u@127.0.0.1:9000/cb",
            "http://:pw@127.0.0.1:9000/cb",
            "u:pw@127.0.0.1:9000",
            "https://u:pw@example.com/cb",
            "http://127.0.0.1:9000/cb?access_token=t0ken",
            "http://127.0.0.1:9000/cb?",
            "http://127.0.0.1:9000/cb#t0ken",
        ] {
            assert!(
                command(uri).ends_with(" --redirect-uri=<uri>"),
                "{uri}: {}",
                command(uri)
            );
        }
        assert!(
            command("http://127.0.0.1:9000/cb")
                .ends_with(" --redirect-uri=http://127.0.0.1:9000/cb")
        );
    }

    /// `auth migrate` and a resumed `auth login` need the username or client
    /// ID the method binds saved, so without one the notice names the full
    /// sign-in, even where the command used none either.
    #[test]
    fn the_legacy_notice_names_the_full_sign_in_when_the_bound_value_is_not_saved() {
        let config = Path::new("/c/config.toml");
        let oauth = ProfileConfig {
            instance: Some("https://dev.service-now.com".into()),
            auth_type: Some("oauth".into()),
            token: Some("t".into()),
            ..ProfileConfig::default()
        };
        let basic = ProfileConfig {
            instance: Some("https://dev.service-now.com".into()),
            auth_type: Some("basic".into()),
            password: Some("p".into()),
            ..ProfileConfig::default()
        };
        for (section, auth_type, tail) in [
            (&oauth, AuthType::OAuth, "--method=oauth --client-id=<id>"),
            (&basic, AuthType::Basic, "--method=basic --username=<name>"),
        ] {
            assert_eq!(
                legacy_plaintext_notice("w", section, section, auth_type, config, true),
                format!(
                    "profile w reads a plaintext copy of its credential from /c/config.toml; \
                     run `servicenow auth login --profile w \
                     --instance=https://dev.service-now.com {tail}` to store it in the DPAPI store"
                )
            );
            assert_eq!(
                legacy_plaintext_notice("w", section, section, auth_type, config, false),
                format!(
                    "profile w reads a plaintext copy of its credential from /c/config.toml; \
                     run `servicenow auth login --profile w \
                     --instance=https://dev.service-now.com {tail}` to store it in the OS keychain"
                )
            );
        }
    }

    #[test]
    fn the_legacy_login_names_the_method_the_credential_is_read_with() {
        let config = Path::new("/c/config.toml");
        let marked = |auth_type: &str| ProfileConfig {
            auth_type: Some(auth_type.into()),
            credential_store: Some("file".into()),
            ..resumable()
        };
        // SERVICENOW_AUTH_TYPE can make the effective method differ from the saved one.
        let saved_basic = marked("basic");
        assert_eq!(
            legacy_plaintext_notice(
                "w",
                &saved_basic,
                &saved_basic,
                AuthType::Bearer,
                config,
                false
            ),
            "profile w reads a plaintext copy of its credential from /c/config.toml; \
             run `servicenow auth login --profile w --method=bearer` to store it in the OS keychain, or \
             `servicenow auth login --profile w --method=bearer --credential-store plaintext` \
             to keep it in plaintext on purpose"
        );
        // A blank saved method reads as unset, so `auth login` would detect one.
        let blank = marked("  ");
        assert_eq!(
            legacy_plaintext_notice("w", &blank, &blank, AuthType::Basic, config, false),
            "profile w reads a plaintext copy of its credential from /c/config.toml; \
             run `servicenow auth login --profile w --method=basic` to store it in the OS keychain, or \
             `servicenow auth login --profile w --method=basic --credential-store plaintext` \
             to keep it in plaintext on purpose"
        );
        // A saved method that only differs in spelling needs no `--method`.
        let spelled = marked(" Bearer ");
        assert_eq!(
            legacy_plaintext_notice("w", &spelled, &spelled, AuthType::Bearer, config, false),
            "profile w reads a plaintext copy of its credential from /c/config.toml; \
             run `servicenow auth login --profile w` to store it in the OS keychain, or \
             `servicenow auth login --profile w --credential-store plaintext` to keep it in plaintext on purpose"
        );
    }

    #[test]
    fn on_a_dpapi_platform_the_notice_names_migrate_only_when_it_reads_the_same_method() {
        let config = Path::new("/c/config.toml");
        let untyped = resumable();
        let blank = ProfileConfig {
            auth_type: Some("  ".into()),
            ..resumable()
        };
        // `auth migrate` reads an untyped section as basic.
        assert_eq!(
            legacy_plaintext_notice("w", &untyped, &untyped, AuthType::Basic, config, true),
            "profile w reads a plaintext copy of its credential from /c/config.toml; \
             run `servicenow auth migrate --profile w` to move it to the DPAPI store"
        );
        assert_eq!(
            legacy_plaintext_notice("w", &untyped, &untyped, AuthType::Bearer, config, true),
            "profile w reads a plaintext copy of its credential from /c/config.toml; \
             run `servicenow auth login --profile w --method=bearer` to store it in the DPAPI store"
        );
        assert_eq!(
            legacy_plaintext_notice("w", &blank, &blank, AuthType::Basic, config, true),
            "profile w reads a plaintext copy of its credential from /c/config.toml; \
             run `servicenow auth login --profile w --method=basic` to store it in the DPAPI store"
        );
    }

    #[test]
    fn the_legacy_login_names_the_values_the_command_took_from_elsewhere() {
        let config = Path::new("/c/config.toml");
        let saved = ProfileConfig {
            auth_type: Some("basic".into()),
            read_only: Some(true),
            ..resumable()
        };
        // An instance from SERVICENOW_INSTANCE or `--instance`, where the
        // section saves none or another; the same one spelled differently
        // still resumes.
        let elsewhere = |instance: &str, username: &str| ProfileConfig {
            instance: Some(instance.into()),
            username: Some(username.into()),
            ..saved.clone()
        };
        let full = "servicenow auth login --profile w --instance=https://other.service-now.com \
                    --method=basic --username=alice --read-only";
        for (saved, used, dpapi_platform, remedy) in [
            (
                ProfileConfig {
                    instance: None,
                    ..saved.clone()
                },
                elsewhere("https://other.service-now.com", "alice"),
                false,
                format!("run `{full}` to store it in the OS keychain"),
            ),
            (
                saved.clone(),
                elsewhere("https://other.service-now.com", "alice"),
                true,
                format!("run `{full}` to store it in the DPAPI store"),
            ),
            // A username from SERVICENOW_USERNAME or `--username`.
            (
                saved.clone(),
                elsewhere("https://dev.service-now.com", "bob"),
                true,
                "run `servicenow auth login --profile w --instance=https://dev.service-now.com \
                 --method=basic --username=bob --read-only` to store it in the DPAPI store"
                    .to_owned(),
            ),
            (
                saved.clone(),
                elsewhere("dev", " alice "),
                true,
                "run `servicenow auth migrate --profile w` to move it to the DPAPI store"
                    .to_owned(),
            ),
        ] {
            assert_eq!(
                legacy_plaintext_notice(
                    "w",
                    &saved,
                    &used,
                    AuthType::Basic,
                    config,
                    dpapi_platform
                ),
                format!(
                    "profile w reads a plaintext copy of its credential from /c/config.toml; {remedy}"
                )
            );
        }
    }

    fn paths(paths: &[&str]) -> Vec<PathBuf> {
        paths.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn the_remaining_plaintext_notice_lists_every_copy_and_the_cleanup() {
        let held = |held: &[&str]| Copies {
            cleanup: Places {
                held: paths(held),
                ..Places::default()
            },
            ..Copies::default()
        };
        let config = Path::new("/c/config.toml");
        assert_eq!(
            remaining_plaintext_notice("w", &held(&["/c/config.toml"]), config, &[]).unwrap(),
            "profile w is in the DPAPI store, but a plaintext copy of its credential remains in \
             /c/config.toml; run `servicenow auth verify --profile w`, then run \
             `servicenow auth forget-plaintext --profile w`"
        );
        // A leftover copy among them may be one `forget-plaintext` keeps, so
        // the step says it names those.
        let with_leftover = Copies {
            cleanup: Places {
                held: paths(&["/c/config.toml"]),
                other: paths(&["/c/.tmpAb12Cd"]),
                possible: Vec::new(),
            },
            leftover: true,
            ..Copies::default()
        };
        assert_eq!(
            remaining_plaintext_notice("w", &with_leftover, config, &["token"]).unwrap(),
            "profile w is in the DPAPI store, but a plaintext copy of its credential remains in \
             /c/config.toml, and other plaintext remains in /c/.tmpAb12Cd; run \
             `servicenow auth verify --profile w`, then run \
             `servicenow auth forget-plaintext --profile w`, which keeps and names a leftover \
             copy that holds a secret the config lacks, and delete the \
             legacy `token` field, which its sign-in does not use and `forget-plaintext` keeps, \
             from /c/config.toml by hand if you no longer need it"
        );
        assert_eq!(
            remaining_plaintext_notice("w", &held(&[]), config, &["password", "token"]).unwrap(),
            "profile w is in the DPAPI store, but /c/config.toml still holds the legacy `password` \
             and `token` fields, which its sign-in does not use and `forget-plaintext` keeps; \
             delete them by hand if you no longer need them"
        );
        assert_eq!(
            remaining_plaintext_notice("w", &held(&[]), config, &[]),
            None
        );
        assert_eq!(
            migration_advice("w", &with_leftover),
            "this secret is now in the Windows DPAPI store. A plaintext copy remains in \
             /c/config.toml, and other plaintext remains in /c/.tmpAb12Cd; run \
             `servicenow auth verify --profile w`, then run \
             `servicenow auth forget-plaintext --profile w`, which keeps and names a leftover \
             copy that holds a secret the config lacks. Older backups \
             may still hold it, so rotate it."
        );
    }

    /// What a cleanup kept is named with the step to delete it by hand, after
    /// what it may still clean up.
    #[test]
    fn a_summary_names_what_the_cleanup_kept_for_deleting_by_hand() {
        let kept = |held: &[&str], possible: &[&str]| Copies {
            by_hand: Places {
                held: paths(held),
                other: Vec::new(),
                possible: paths(possible),
            },
            ..Copies::default()
        };
        assert_eq!(kept(&[], &[]).by_hand(), None);
        assert_eq!(
            kept(&["/c/.tmpAb12Cd", "/c/.tmpZz99Yy"], &[]).summary(),
            "/c/.tmpAb12Cd, /c/.tmpZz99Yy hold plaintext, so inspect them and delete them by hand"
        );
        let both = Copies {
            cleanup: Places {
                possible: paths(&["/c/config.toml.0123456789abcdef.tmp"]),
                ..Places::default()
            },
            ..kept(&["/c/.tmpAb12Cd"], &["/c/.tmpZz99Yy"])
        };
        assert_eq!(
            both.summary(),
            "a plaintext copy of the credential may remain in \
             /c/config.toml.0123456789abcdef.tmp; /c/.tmpAb12Cd holds plaintext and \
             /c/.tmpZz99Yy may hold plaintext, so inspect them and delete them by hand"
        );
    }

    /// A copy whose content was not checked (a staged copy that cannot be
    /// parsed, say) is named as one that may hold the credential, and one
    /// holding only other secrets as other plaintext.
    #[test]
    fn copies_name_a_copy_not_known_to_hold_the_credential_as_possible() {
        let copies = |held: &[&str], other: &[&str], possible: &[&str]| Copies {
            cleanup: Places {
                held: paths(held),
                other: paths(other),
                possible: paths(possible),
            },
            ..Copies::default()
        };
        let lead = "a plaintext copy";
        assert_eq!(
            copies(&["/c/config.toml"], &[], &[]).describe(lead),
            "a plaintext copy remains in /c/config.toml"
        );
        assert_eq!(
            copies(&[], &[], &["/c/a.tmp", "/c/b.tmp"]).describe(lead),
            "a plaintext copy may remain in /c/a.tmp, /c/b.tmp"
        );
        assert_eq!(
            copies(&["/c/config.toml"], &[], &["/c/a.tmp"]).describe(lead),
            "a plaintext copy remains in /c/config.toml and may remain in /c/a.tmp"
        );
        assert_eq!(
            copies(&[], &["/c/a.tmp"], &[]).describe(lead),
            "plaintext remains in /c/a.tmp"
        );
        assert_eq!(
            copies(&[], &["/c/a.tmp"], &[]).describe("A plaintext copy"),
            "Plaintext remains in /c/a.tmp"
        );
        let unlisted = Copies {
            unlisted: true,
            ..copies(&["/c/config.toml"], &[], &["/c"])
        };
        assert_eq!(
            unlisted.describe(lead),
            "a plaintext copy remains in /c/config.toml and may remain in /c (a directory that \
             cannot be listed: make it readable so they can be found)"
        );
        assert_eq!(
            migration_advice("w", &copies(&[], &[], &["/c/a.tmp"])),
            "this secret is now in the Windows DPAPI store. A plaintext copy may remain in \
             /c/a.tmp; run `servicenow auth verify --profile w`, then run \
             `servicenow auth forget-plaintext --profile w`. Older backups may still hold it, so \
             rotate it."
        );
    }

    #[test]
    fn sign_in_command_carries_every_setting_the_login_writes() {
        let section = ProfileConfig {
            instance: Some("https://x.example.com".into()),
            auth_type: Some("oauth".into()),
            client_id: Some("client-1".into()),
            oauth_scope: Some("useraccount admin".into()),
            redirect_uri: Some("http://127.0.0.1:9000/cb".into()),
            read_only: Some(true),
            ..ProfileConfig::default()
        };
        assert_eq!(
            sign_in_command("w", &section, Some("keyring")).unwrap(),
            "servicenow auth login --profile w --instance=https://x.example.com --method=oauth \
             --client-id=client-1 --scope='useraccount admin' \
             --redirect-uri=http://127.0.0.1:9000/cb --read-only --credential-store=keyring"
        );
        let basic = ProfileConfig {
            username: Some("-alice".into()),
            ..ProfileConfig::default()
        };
        // On Windows the advice is quoted for PowerShell, which quotes a word
        // that does not start with a letter.
        let (alice, w) = if cfg!(windows) {
            ("'-alice'", "'-w'")
        } else {
            ("-alice", "-w")
        };
        assert_eq!(
            sign_in_command("w", &basic, None).unwrap(),
            format!(
                "servicenow auth login --profile w --instance=<url> --method=basic --username={alice}"
            )
        );
        let bearer = ProfileConfig {
            auth_type: Some("bearer".into()),
            ..ProfileConfig::default()
        };
        for (store, flag) in [
            (Some("plaintext"), " --credential-store=plaintext"),
            (Some("dpapi"), " --credential-store=dpapi"),
            (Some("file"), ""),
            (None, ""),
        ] {
            assert_eq!(
                sign_in_command("-w", &bearer, store).unwrap(),
                format!(
                    "servicenow auth login --profile={w} --instance=<url> --method=bearer{flag}"
                )
            );
        }
    }

    #[test]
    fn spellable_refuses_what_the_target_shell_cannot_pass_intact() {
        for windows in [false, true] {
            assert!(spellable("O'Brien Smith", windows));
            assert!(spellable(r"C:\dir\name", windows));
            assert!(!spellable("a\nb", windows));
            assert!(!spellable("a\tb", windows));
        }
        assert!(spellable("say \"hi\"", false));
        assert!(!spellable("say \"hi\"", true));
        assert!(spellable("ends in \\", false));
        assert!(!spellable("ends in \\", true));
    }

    #[test]
    fn posix_word_keeps_plain_values_and_quotes_the_rest() {
        assert_eq!(posix_word("https://x.example.com"), "https://x.example.com");
        assert_eq!(posix_word("a.b@example.com"), "a.b@example.com");
        assert_eq!(posix_word("jane doe"), "'jane doe'");
        assert_eq!(posix_word("o'brien"), "'o'\\''brien'");
        assert_eq!(posix_word("$(id)"), "'$(id)'");
        assert_eq!(posix_word(""), "''");
        assert_eq!(posix_word("=ls"), "'=ls'");
        assert_eq!(posix_word("a=b"), "a=b");
    }

    #[test]
    fn powershell_word_keeps_plain_values_and_quotes_the_rest() {
        assert_eq!(
            powershell_word("https://x.example.com"),
            "https://x.example.com"
        );
        assert_eq!(powershell_word("a.b@example.com"), "a.b@example.com");
        assert_eq!(powershell_word("jane doe"), "'jane doe'");
        assert_eq!(powershell_word("o'brien"), "'o''brien'");
        assert_eq!(
            powershell_word("o\u{2019}brien"),
            "'o\u{2019}\u{2019}brien'"
        );
        assert_eq!(powershell_word("$(id)"), "'$(id)'");
        assert_eq!(powershell_word(""), "''");
        assert_eq!(powershell_word("a,b"), "'a,b'");
        assert_eq!(powershell_word("@a"), "'@a'");
        assert_eq!(powershell_word("1e3"), "'1e3'");
        assert_eq!(powershell_word("a\"`$b"), "'a\"`$b'");
    }

    #[test]
    fn sign_in_command_puts_a_placeholder_for_a_value_holding_a_control_character() {
        // No quoting reads back the same in sh, dash, bash, zsh and
        // PowerShell for a newline, so such a value is never spelled out.
        let oauth = ProfileConfig {
            instance: Some("https://x.exa\nmple.com".into()),
            auth_type: Some("oauth".into()),
            client_id: Some("c\u{85}1".into()),
            oauth_scope: Some("a\tb".into()),
            redirect_uri: Some("http://127.0.0.1/c\rb".into()),
            ..ProfileConfig::default()
        };
        assert_eq!(
            sign_in_command("w", &oauth, None).unwrap(),
            "servicenow auth login --profile w --instance=<url> --method=oauth \
             --client-id=<id> --scope=<scope> --redirect-uri=<uri>"
        );
        let basic = ProfileConfig {
            instance: Some("https://x.example.com".into()),
            username: Some("o'brien\nx".into()),
            ..ProfileConfig::default()
        };
        assert_eq!(
            sign_in_command("w", &basic, None).unwrap(),
            "servicenow auth login --profile w --instance=https://x.example.com \
             --method=basic --username=<name>"
        );
    }

    #[test]
    fn a_frame_that_never_confirms_runs_take_four_times_and_never_the_operation() {
        let takes = Cell::new(0);
        let restarts = Cell::new(0);
        let result = acquire_with(
            || {
                takes.set(takes.get() + 1);
                Ok(())
            },
            |_| Ok(false),
            || restarts.set(restarts.get() + 1),
        );
        assert_eq!(takes.get(), 4);
        assert_eq!(restarts.get(), 3);
        let error = result.unwrap_err();
        assert!(is_lock_timeout(&error), "{error}");
        assert!(
            error
                .to_string()
                .contains("being changed by another servicenow process")
        );
    }

    #[test]
    fn a_frame_that_confirms_on_the_second_try_restarts_once() {
        let takes = Cell::new(0);
        let held = acquire_with(
            || {
                takes.set(takes.get() + 1);
                Ok(takes.get())
            },
            |taken| Ok(*taken == 2),
            || {},
        )
        .unwrap();
        assert_eq!(held, 2);
        assert_eq!(takes.get(), 2);
    }
}

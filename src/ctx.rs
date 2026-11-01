// SPDX-FileCopyrightText: 2021 László Vaskó <opensource@vlaci.email>
// SPDX-License-Identifier: MPL-2.0

use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail};

use crate::{
    cache::{self, CacheEntry},
    config::{AgeIdentities, AgeIdentity, AppConfig, Container, GitConfig},
    git,
};

/// Environment variable holding the identity file text itself, never a path.
pub(crate) const IDENTITY_ENV: &str = "GIT_AGECRYPT_IDENTITY";

/// Set by `on` in the shared config. Without it (`init`) a missing key fails
/// the checkout and the process filter decrypts in every worktree.
pub(crate) const LOCK_KEY: &str = "git-agecrypt.policy.locked";

/// Directories of the age plugins, found by `on` in the owner's shell. age
/// runs a plugin by its canonical path from a temporary directory, so a
/// version manager shim (mise, asdf) first on the PATH of a GUI git client
/// runs the manager itself, not the plugin.
pub(crate) const PLUGIN_DIR_KEY: &str = "git-agecrypt.plugin.dir";

/// Recipients fingerprint and plaintext of a ciphertext this worktree saw.
pub(crate) type Seen = ([u8; 32], Vec<u8>);

pub(crate) trait Context {
    type Repo: git::Repository;

    fn repo(&self) -> &Self::Repo;

    fn store_cache(&self, for_path: &Path, entry: &CacheEntry) -> Result<()>;

    fn load_cache(&self, for_path: &Path) -> Result<Option<CacheEntry>>;

    /// Plaintext hashes of every file decrypted in this worktree (check spots
    /// copies of ring content outside the rings with them).
    fn cached_plaintext_hashes(&self) -> Result<HashSet<[u8; 32]>>;

    /// The working file still holds the plaintext last decrypted or encrypted.
    fn matches_cache(&self, for_path: &Path) -> Result<bool> {
        let Some(entry) = self.load_cache(for_path)? else {
            return Ok(false);
        };
        Ok(fs::read(for_path)
            .is_ok_and(|data| *blake3::hash(&data).as_bytes() == entry.plaintext_hash))
    }

    fn current_exe(&self) -> Result<String>;

    fn remove_sidecar_files(&self) -> Result<()>;

    /// Remember the plaintext of `ciphertext` and the recipients it was
    /// encrypted to, so diffs and clean work later without a key.
    fn store_plain(&self, ciphertext: &[u8], recipients: [u8; 32], plaintext: &[u8]) -> Result<()>;

    fn load_plain(&self, ciphertext: &[u8]) -> Result<Option<Seen>>;

    /// The shared config was wired by `on` ([`LOCK_KEY`]).
    fn wired_by_on(&self) -> Result<bool>;

    fn age_identities(&self) -> Box<dyn Container<Item = AgeIdentity> + '_>;

    /// `git-agecrypt.config.identityCommand` values: commands that print an
    /// age identity file (e.g. a secret manager read), run once per process.
    fn identity_commands(&self) -> Result<Vec<String>>;

    /// The identity file text in `GIT_AGECRYPT_IDENTITY`, when set and not
    /// empty: a secret manager hands it to one command, nothing is stored.
    fn identity_env(&self) -> Option<String> {
        std::env::var(IDENTITY_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
    }

    /// Any key source at all, so `on` can refuse before it unlocks anything.
    fn has_identity_source(&self) -> Result<bool> {
        Ok(self.identity_env().is_some()
            || !self.identity_commands()?.is_empty()
            || !self.age_identities().list()?.is_empty())
    }

    /// Policy digest pinned by `git-agecrypt on`, present only in an unlocked
    /// worktree. When set, clean refuses to encrypt under any other policy.
    fn pinned_policy(&self) -> Result<Option<String>>;

    /// [`PLUGIN_DIR_KEY`] values, set only in a worktree unlocked by `on`.
    fn plugin_dirs(&self) -> Result<Vec<String>>;

    fn config(&self) -> Result<AppConfig>;
}

struct ContextWrapper<R: git::Repository> {
    repo: R,
}

impl<R: git::Repository> ContextWrapper<R> {
    pub(crate) fn new(repo: R) -> Self {
        Self { repo }
    }

    fn sidecar_directory(&self) -> PathBuf {
        self.repo.path().join("git-agecrypt")
    }

    // Cache layout, entry format and atomic writes come from vlaci/git-agecrypt
    // 0.6 (László Vaskó, MPL-2.0). Entries are keyed by a hash of the path:
    // bartei's `/` to `!` plus set_extension naming collided for `a.pdf` and
    // `a.json`, and for paths containing `!`.
    fn cache_directory(&self) -> PathBuf {
        self.sidecar_directory().join("v2")
    }

    fn cache_path(&self, for_path: &Path) -> Result<PathBuf> {
        let relpath = for_path.strip_prefix(self.repo.workdir())?;
        Ok(self.cache_directory().join(cache::file_name(relpath)))
    }

    /// Plaintext this worktree saw, by ciphertext hash. The worktree holds the
    /// current plaintext anyway; `off` deletes these with the rest.
    fn plain_path(&self, ciphertext: &[u8]) -> PathBuf {
        self.sidecar_directory()
            .join("plain")
            .join(blake3::hash(ciphertext).to_hex().as_str())
    }
}

/// Write `bytes` to `path` atomically, 0600 in a 0700 directory.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("cache entry has no directory")?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;

    let name = path.file_name().context("cache entry has no name")?;
    let tmp = dir.join(format!(
        "{}.tmp{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let write_result = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&tmp)?.write_all(bytes)?;
        fs::rename(&tmp, path)
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

impl<R: git::Repository> Context for ContextWrapper<R> {
    type Repo = R;
    fn repo(&self) -> &R {
        &self.repo
    }

    fn store_cache(&self, for_path: &Path, entry: &CacheEntry) -> Result<()> {
        write_private(&self.cache_path(for_path)?, &entry.encode())
    }

    fn store_plain(&self, ciphertext: &[u8], recipients: [u8; 32], plaintext: &[u8]) -> Result<()> {
        let path = self.plain_path(ciphertext);
        if path.exists() {
            return Ok(());
        }
        write_private(&path, &[&recipients[..], plaintext].concat())
    }

    fn load_plain(&self, ciphertext: &[u8]) -> Result<Option<Seen>> {
        let path = self.plain_path(ciphertext);
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Some((recipients, plaintext)) = data.split_first_chunk::<32>() else {
            bail!("unreadable plaintext entry {}", path.display());
        };
        Ok(Some((*recipients, plaintext.to_vec())))
    }

    fn wired_by_on(&self) -> Result<bool> {
        Ok(crate::gitcli::config_get(self.repo.workdir(), LOCK_KEY)?.is_some())
    }

    fn load_cache(&self, for_path: &Path) -> Result<Option<CacheEntry>> {
        let path = self.cache_path(for_path)?;
        match File::open(&path) {
            Ok(mut f) => {
                let mut buff = Vec::new();
                f.read_to_end(&mut buff)?;
                let entry = CacheEntry::decode(&buff);
                if entry.is_none() {
                    log::warn!("Ignoring unreadable cache entry {}", path.display());
                }
                Ok(entry)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => bail!(e),
        }
    }

    fn cached_plaintext_hashes(&self) -> Result<HashSet<[u8; 32]>> {
        let entries = match fs::read_dir(self.cache_directory()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashSet::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = HashSet::new();
        for entry in entries {
            if let Some(cached) = CacheEntry::decode(&fs::read(entry?.path())?) {
                out.insert(cached.plaintext_hash);
            }
        }
        Ok(out)
    }

    fn current_exe(&self) -> Result<String> {
        let exe = std::env::current_exe()?;
        // The exe path is embedded into `.git/config` as the filter / diff
        // driver command. git's config parser interprets backslashes as
        // escape introducers (`\n`, `\t`, …) and silently swallows unknown
        // escapes — `D:\a\git-agecrypt\…\git-agecrypt.exe` round-trips as
        // `D:agit-agecrypttargetdebuggit-agecrypt.exe` and the spawn fails
        // with "command not found". Normalise to forward slashes; both
        // `git` and `cmd.exe` accept forward-slash paths on Windows.
        let s = exe.to_str().with_context(|| {
            format!(
                "Executable path {} is not valid UTF-8; git filter commands cannot encode it",
                exe.display()
            )
        })?;
        let normalized = if cfg!(windows) {
            s.replace('\\', "/")
        } else {
            s.to_string()
        };
        Ok(normalized)
    }

    fn remove_sidecar_files(&self) -> Result<()> {
        let dir = self.sidecar_directory();
        fs::remove_dir_all(dir).or_else(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(err)
            }
        })?;
        Ok(())
    }

    fn age_identities(&self) -> Box<dyn Container<Item = AgeIdentity> + '_> {
        let cfg = GitConfig::new(self, "identity".into());
        Box::new(AgeIdentities::new(cfg))
    }

    fn identity_commands(&self) -> Result<Vec<String>> {
        // libgit2 matches the lowercased key name.
        Ok(self
            .repo
            .list_config(r"^git-agecrypt\.config\.identitycommand$")?)
    }

    fn pinned_policy(&self) -> Result<Option<String>> {
        Ok(self
            .repo
            .list_config(r"^git-agecrypt\.policy\.pinned$")?
            .pop())
    }

    fn plugin_dirs(&self) -> Result<Vec<String>> {
        Ok(self
            .repo
            .list_config(&format!("^{}$", regex::escape(PLUGIN_DIR_KEY)))?)
    }

    fn config(&self) -> Result<AppConfig> {
        Ok(AppConfig::load(
            &PathBuf::from("git-agecrypt.toml"),
            self.repo.workdir(),
        )?)
    }
}

pub(crate) fn new(repo: git::LibGit2Repository) -> impl Context<Repo = git::LibGit2Repository> {
    ContextWrapper::new(repo)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal in-memory `Repository` so the cache tests can pin down
    /// `workdir`/`path` without spinning up libgit2.
    struct FakeRepo {
        workdir: PathBuf,
        gitdir: PathBuf,
        /// Values returned for any `list_config` query.
        config_values: Vec<String>,
    }

    impl git::Repository for FakeRepo {
        fn workdir(&self) -> &Path {
            &self.workdir
        }
        fn path(&self) -> &Path {
            &self.gitdir
        }
        fn has_blob(&self, _: &[u8]) -> git::Result<bool> {
            Ok(false)
        }

        fn get_file_contents(&self, _: &Path) -> git::Result<Vec<u8>> {
            unimplemented!()
        }
        fn get_index_contents(&self, _: &Path) -> git::Result<Vec<u8>> {
            unimplemented!()
        }
        fn add_config(&self, _: &str, _: &str) -> git::Result<()> {
            unimplemented!()
        }
        fn contains_config(&self, _: &str, _: &str) -> bool {
            unimplemented!()
        }
        fn remove_config(&self, _: &str, _: &str) -> git::Result<()> {
            unimplemented!()
        }
        fn list_config(&self, key: &str) -> git::Result<Vec<String>> {
            assert!(
                key.starts_with('^') && key.ends_with('$'),
                "anchored: {key}"
            );
            Ok(self.config_values.clone())
        }
        fn set_config(&self, _: &str, _: &str) -> git::Result<()> {
            unimplemented!()
        }
        fn remove_config_section(&self, _: &str) -> git::Result<()> {
            unimplemented!()
        }
    }

    fn fake_ctx() -> (assert_fs::TempDir, ContextWrapper<FakeRepo>) {
        let dir = assert_fs::TempDir::new().unwrap();
        let workdir = dir.path().to_path_buf();
        let gitdir = workdir.join(".git");
        std::fs::create_dir_all(&gitdir).unwrap();
        let ctx = ContextWrapper::new(FakeRepo {
            workdir,
            gitdir,
            config_values: vec!["op read op://vault/key".into()],
        });
        (dir, ctx)
    }

    #[test]
    fn identity_commands_come_from_git_config() {
        let (_dir, ctx) = fake_ctx();
        assert_eq!(
            ctx.identity_commands().unwrap(),
            vec!["op read op://vault/key"]
        );
    }

    #[test]
    fn unreadable_cache_entries_are_ignored_not_fatal() {
        // A truncated or foreign file in the cache directory (a crash mid-write
        // of an older version, a stray file) must only cost a re-encryption.
        let (dir, ctx) = fake_ctx();
        let target = dir.path().join("secrets/note.txt");
        ctx.store_cache(&target, &entry(b"x")).unwrap();
        fs::write(ctx.cache_path(&target).unwrap(), b"GARBAGE").unwrap();
        assert!(ctx.load_cache(&target).unwrap().is_none());
        // And a fresh store repairs it.
        ctx.store_cache(&target, &entry(b"y")).unwrap();
        assert_eq!(ctx.load_cache(&target).unwrap().unwrap().ciphertext, b"y");
    }

    #[test]
    fn store_cache_leaves_no_temp_file_behind() {
        let (dir, ctx) = fake_ctx();
        let target = dir.path().join("secrets/note.txt");
        ctx.store_cache(&target, &entry(b"x")).unwrap();
        ctx.store_cache(&target, &entry(b"y")).unwrap();
        let names: Vec<String> = fs::read_dir(ctx.cache_directory())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(!names[0].contains(".tmp"), "{names:?}");
    }

    #[test]
    fn cache_paths_outside_the_worktree_are_rejected() {
        let (_dir, ctx) = fake_ctx();
        assert!(
            ctx.load_cache(Path::new("/definitely/elsewhere/x"))
                .is_err()
        );
    }

    #[test]
    fn remove_sidecar_files_deletes_the_whole_cache() {
        let (dir, ctx) = fake_ctx();
        let target = dir.path().join("secrets/note.txt");
        ctx.store_cache(&target, &entry(b"x")).unwrap();
        assert!(ctx.sidecar_directory().is_dir());
        ctx.remove_sidecar_files().unwrap();
        assert!(!ctx.sidecar_directory().exists());
    }

    fn entry(ciphertext: &[u8]) -> CacheEntry {
        CacheEntry {
            plaintext_hash: [1; 32],
            recipients: [2; 32],
            ciphertext: ciphertext.to_vec(),
        }
    }

    #[test]
    fn cache_names_are_flat_and_distinct_per_path() {
        let (dir, ctx) = fake_ctx();
        let name = |rel: &str| ctx.cache_path(&dir.path().join(rel)).unwrap();
        let pdf = name("ring/E-2026-0042.pdf");
        assert_eq!(pdf.parent().unwrap(), ctx.cache_directory());
        // Same stem, other extension: bartei's naming mapped both to one entry.
        assert_ne!(pdf, name("ring/E-2026-0042.json"));
        // `!` in a path: the old `/` to `!` folding mapped both to one entry.
        assert_ne!(name("a!b/c"), name("a/b!c"));
    }

    #[test]
    fn cache_round_trips_through_store_load() {
        let (dir, ctx) = fake_ctx();
        let target = dir.path().join("secrets/note.txt");
        ctx.store_cache(&target, &entry(b"ciphertext")).unwrap();
        let loaded = ctx.load_cache(&target).unwrap().unwrap();
        assert_eq!(loaded.ciphertext, b"ciphertext");
        assert_eq!(loaded.recipients, [2; 32]);
    }

    #[cfg(unix)]
    #[test]
    fn cache_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, ctx) = fake_ctx();
        let target = dir.path().join("secrets/note.txt");
        ctx.store_cache(&target, &entry(b"x")).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&ctx.cache_path(&target).unwrap()), 0o600);
        assert_eq!(mode(&ctx.cache_directory()), 0o700);
    }

    #[test]
    fn load_cache_returns_none_when_missing() {
        let (dir, ctx) = fake_ctx();
        let target = dir.path().join("never-stored.txt");
        assert!(ctx.load_cache(&target).unwrap().is_none());
    }

    #[test]
    fn remove_sidecar_files_is_idempotent_when_absent() {
        let (_dir, ctx) = fake_ctx();
        // No cache dir exists yet — must not error.
        ctx.remove_sidecar_files().unwrap();
    }

    #[test]
    fn current_exe_returns_normalized_string() {
        // Smoke test: in the test process the current_exe is the test
        // binary path and is always valid UTF-8.
        let (_dir, ctx) = fake_ctx();
        let s = ctx.current_exe().unwrap();
        if cfg!(windows) {
            assert!(
                !s.contains('\\'),
                "windows must normalise to forward slashes"
            );
        }
        assert!(!s.is_empty());
    }
}

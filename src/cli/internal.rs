// SPDX-FileCopyrightText: 2021 László Vaskó <opensource@vlaci.email>
// SPDX-License-Identifier: MPL-2.0

use std::{
    cell::{Cell, OnceCell},
    fs,
    io::{self, IsTerminal, Read, Write},
    path::Path,
    process::{Command, Stdio},
};

use ::age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context as _, Result, bail};

use crate::{
    age,
    cache::{self, CacheEntry},
    ctx::{Context, IDENTITY_ENV},
    git::Error as GitError,
    git::Repository,
    policy,
};

type Identities = Vec<Box<dyn ::age::Identity>>;

/// What a diff shows for a ring file when the git command has no key, before
/// a short hash of the ciphertext: without it both sides read the same and git
/// would show no change at all.
const KEYLESS_TEXTCONV: &str = "age ciphertext, no key in this git command:";

pub(crate) struct CommandContext<C: Context> {
    pub ctx: C,
    /// Loaded once per process, so a long-running filter reads the secret
    /// store once. A failure is kept too: a cancelled secret-store prompt must
    /// not come back once per file.
    identities: OnceCell<std::result::Result<Identities, String>>,
    /// The keyless notice is said once per git command, not once per file.
    warned: Cell<bool>,
    /// Read once: a git config lookup per file would cost a process each.
    on: OnceCell<bool>,
}

impl<C: Context> CommandContext<C> {
    pub(crate) fn new(ctx: C) -> Self {
        Self {
            ctx,
            identities: OnceCell::new(),
            warned: Cell::new(false),
            on: OnceCell::new(),
        }
    }

    fn identities(&self) -> Result<&Identities> {
        self.identities
            .get_or_init(|| identities_at_hand(&self.ctx).map_err(|e| format!("{e:#}")))
            .as_ref()
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// No key in this process: `GIT_AGECRYPT_IDENTITY` lives only for the
    /// command a secret manager filled it for, so a later pull has none.
    /// Only behind `on`: elsewhere a missing key fails the git command.
    fn keyless(&self) -> Result<bool> {
        Ok(self.identities()?.is_empty() && self.on()?)
    }

    fn on(&self) -> Result<bool> {
        if let Some(on) = self.on.get() {
            return Ok(*on);
        }
        let on = self.ctx.wired_by_on()?;
        Ok(*self.on.get_or_init(|| on))
    }

    /// Behind `on` only: an `init` clone keeps no plaintext history.
    fn remember(&self, ciphertext: &[u8], recipients: [u8; 32], plaintext: &[u8]) -> Result<()> {
        if self.on()? {
            self.ctx.store_plain(ciphertext, recipients, plaintext)?;
        }
        Ok(())
    }

    /// The index or HEAD blob, when this worktree saw it hold `contents`
    /// (for `recipients`, if given). Without it, a keyless clean could only
    /// encrypt anew, and git would take the same plaintext for a change.
    fn seen_blob(
        &self,
        file: &Path,
        contents: &[u8],
        recipients: Option<[u8; 32]>,
    ) -> Result<Option<Vec<u8>>> {
        if !self.on()? {
            return Ok(None);
        }
        let repo = self.ctx.repo();
        for blob in [repo.get_index_contents(file), repo.get_file_contents(file)] {
            let blob = match blob {
                Ok(blob) => blob,
                Err(GitError::NotExist(_)) => continue,
                Err(e) => return Err(e.into()),
            };
            if let Some((fp, plain)) = self.ctx.load_plain(&blob)?
                && plain == contents
                && recipients.is_none_or(|r| fp == r)
            {
                return Ok(Some(blob));
            }
        }
        Ok(None)
    }

    /// For a person at a terminal only: a diff smudges every blob it shows
    /// too, and tools that capture stderr (gitleaks) take any line for a
    /// failure.
    fn warn_keyless(&self) {
        if !self.warned.replace(true) && io::stderr().is_terminal() {
            eprintln!(
                "git-agecrypt: no key in this git command, ring files stay ciphertext \
                 here: git-agecrypt on decrypts them"
            );
        }
    }

    pub(crate) fn clean(&self, file: impl AsRef<Path>) -> Result<()> {
        let mut contents = vec![];
        io::stdin().read_to_end(&mut contents)?;
        let result = self.clean_bytes(file.as_ref(), contents)?;
        Ok(io::stdout().write_all(&result)?)
    }

    /// Encrypt for the index. Reuses the cached or HEAD ciphertext only while
    /// both the plaintext and the recipients are unchanged (vlaci/git-agecrypt
    /// 0.6 logic), so a recipient change re-encrypts instead of silently
    /// keeping the old recipients.
    pub(crate) fn clean_bytes(&self, file: &Path, contents: Vec<u8>) -> Result<Vec<u8>> {
        log::info!("Encrypting file");
        let workdir = self.ctx.repo().workdir().to_path_buf();
        // A policy that no longer parses (a bad pull) has moved too.
        let drifted = match self.ctx.pinned_policy()? {
            Some(pinned) => policy::digest(&workdir).map_or(true, |d| d != pinned),
            None => false,
        };
        if drifted {
            // git re-cleans stat-dirty files on reset, status or stash: what git
            // already holds goes back unchanged, nothing is encrypted anew.
            if let Some(seen) = self.seen_blob(&workdir.join(file), &contents, None)? {
                return Ok(seen);
            }
            if let Some(held) = self.held_ciphertext(&workdir.join(file), &contents)? {
                return Ok(held);
            }
            bail!(
                "rings or recipients changed since git-agecrypt on: refusing to encrypt {}",
                file.display()
            );
        }
        // Already ciphertext: a blob git holds (a failed smudge left it) or one a
        // key here opens (a copied .age). Encrypting it again would hide it
        // behind two layers; storing an unknown one as-is could store plaintext
        // behind a forged header.
        if contents.starts_with(age::MAGIC) {
            if self.ctx.repo().has_blob(&contents)?
                || matches!(
                    age::decrypt_with(self.identities()?, &contents),
                    Ok(Some(_))
                )
            {
                return Ok(contents);
            }
            bail!(
                "{}: starts like age ciphertext, but neither git nor a key here knows it: \
                 refusing to store it as-is",
                file.display()
            );
        }
        let file = workdir.join(file);
        let hash = *blake3::hash(&contents).as_bytes();
        let recipients = self.ctx.config()?.get_public_keys(&file)?;
        let fp = cache::recipients_fingerprint(&recipients);
        let known =
            |e: &CacheEntry| e.recipients == fp || e.recipients == cache::UNKNOWN_RECIPIENTS;
        let entry = self.ctx.load_cache(&file)?;
        // The index first: the cache may hold another encryption of the same
        // plaintext, which git would take for a change. Not after rekey.
        if entry
            .as_ref()
            .is_none_or(|e| e.recipients != cache::FORCE_REENCRYPT)
            && let Some(seen) = self.seen_blob(&file, &contents, Some(fp))?
        {
            self.store(&file, hash, fp, seen.clone())?;
            return Ok(seen);
        }

        if let Some(e) = &entry
            && e.plaintext_hash == hash
            && known(e)
        {
            if e.recipients == cache::UNKNOWN_RECIPIENTS {
                self.store(&file, hash, fp, e.ciphertext.clone())?;
            }
            self.remember(&e.ciphertext, fp, &contents)?;
            return Ok(e.ciphertext.clone());
        }
        if entry.as_ref().is_none_or(known)
            && let Some(head) = self.head_ciphertext_for(&file, &contents, entry.as_ref())?
        {
            self.store(&file, hash, fp, head.clone())?;
            self.remember(&head, fp, &contents)?;
            return Ok(head);
        }
        log::debug!("File or recipients changed since last encryption, re-encrypting");
        let res = age::encrypt(&recipients, &mut &contents[..])?;
        self.store(&file, hash, fp, res.clone())?;
        self.remember(&res, fp, &contents)?;
        Ok(res)
    }

    /// A blob git holds for `contents`: the ciphertext itself, or the cached
    /// ciphertext of unchanged plaintext.
    fn held_ciphertext(&self, file: &Path, contents: &[u8]) -> Result<Option<Vec<u8>>> {
        let repo = self.ctx.repo();
        if contents.starts_with(age::MAGIC) {
            return Ok(repo.has_blob(contents)?.then(|| contents.to_vec()));
        }
        let hash = *blake3::hash(contents).as_bytes();
        Ok(match self.ctx.load_cache(file)? {
            Some(e) if e.plaintext_hash == hash && repo.has_blob(&e.ciphertext)? => {
                Some(e.ciphertext)
            }
            _ => None,
        })
    }

    fn store(&self, file: &Path, hash: [u8; 32], fp: [u8; 32], ciphertext: Vec<u8>) -> Result<()> {
        self.ctx.store_cache(
            file,
            &CacheEntry {
                plaintext_hash: hash,
                recipients: fp,
                ciphertext,
            },
        )
    }

    /// HEAD's ciphertext when it decrypts to `contents`, so the index does not
    /// churn. Encrypting needs public keys only, so this never asks for a key
    /// it does not need: a cache entry holding HEAD's ciphertext already says
    /// whether `contents` is HEAD's plaintext, and without a key a fresh
    /// encryption only costs a new blob.
    fn head_ciphertext_for(
        &self,
        file: &Path,
        contents: &[u8],
        entry: Option<&CacheEntry>,
    ) -> Result<Option<Vec<u8>>> {
        let head = match self.ctx.repo().get_file_contents(file) {
            Ok(v) => v,
            Err(GitError::NotExist(s)) => {
                log::debug!("{s}");
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        if entry.is_some_and(|e| e.ciphertext == head) {
            return Ok(None);
        }
        let ids = match self.identities() {
            Ok(ids) if !ids.is_empty() => ids,
            _ => return Ok(None),
        };
        let decrypted = age::decrypt_with(ids, &head)?.unwrap_or_default();
        Ok((decrypted == contents).then_some(head))
    }

    pub(crate) fn smudge(&self, file: impl AsRef<Path>) -> Result<()> {
        let mut encrypted = vec![];
        io::stdin().read_to_end(&mut encrypted)?;
        let result = self.smudge_bytes(file.as_ref(), encrypted)?;
        Ok(io::stdout().write_all(&result)?)
    }

    pub(crate) fn smudge_bytes(&self, file: &Path, encrypted: Vec<u8>) -> Result<Vec<u8>> {
        log::info!("Decrypting file");
        let file = self.ctx.repo().workdir().join(file);

        if self.keyless()? && encrypted.starts_with(age::MAGIC) {
            // git already holds this blob: clean hands it back unchanged, so
            // the file is not dirty and no plaintext exists anywhere.
            self.warn_keyless();
            return Ok(encrypted);
        }
        if age::crlf_rewritten(&encrypted) {
            bail!(
                "{} looks like an age file whose line endings were rewritten (CRLF), so it \
                 cannot be decrypted: git treated the ciphertext as text. Add `-text` to the \
                 path's .gitattributes entry (e.g. `secrets/* filter=git-agecrypt \
                 diff=git-agecrypt -text`) and check the file out again.",
                file.display()
            );
        }
        let Some(rv) = age::decrypt_with(self.identities()?, &encrypted)? else {
            bail!("Input isn't encrypted")
        };
        log::info!("Decrypted file");
        // Unknown when the toml has no entry for this path: clean upgrades it.
        let fp = self
            .ctx
            .config()
            .ok()
            .and_then(|c| c.get_public_keys(&file).ok())
            .map(|keys| cache::recipients_fingerprint(&keys))
            .unwrap_or(cache::UNKNOWN_RECIPIENTS);
        self.remember(&encrypted, fp, &rv)?;
        self.store(&file, *blake3::hash(&rv).as_bytes(), fp, encrypted)?;
        Ok(rv)
    }

    /// One process per blob (git has no textconv process mode), so the
    /// identityCommand runs per blob here. Never set diff.*.cachetextconv: its
    /// notes would store plaintext in shared refs. A version this worktree
    /// already saw shows from its own plaintext store, with no key.
    pub(crate) fn textconv(&self, path: impl AsRef<Path>) -> Result<()> {
        log::info!("Decrypting file to show in diff");
        let data = fs::read(path)?;
        if data.starts_with(age::MAGIC)
            && let Some((_, plain)) = self.ctx.load_plain(&data)?
        {
            return Ok(io::stdout().write_all(&plain)?);
        }
        if self.keyless()? && data.starts_with(age::MAGIC) {
            let hash = blake3::hash(&data).to_hex();
            let line = format!("{KEYLESS_TEXTCONV} {}\n", &hash.as_str()[..12]);
            return Ok(io::stdout().write_all(line.as_bytes())?);
        }
        let result = match age::decrypt_with(self.identities()?, &data)? {
            Some(rv) => {
                self.remember(&data, cache::UNKNOWN_RECIPIENTS, &rv)?;
                rv
            }
            None => {
                log::info!("File isn't encrypted, probably a working copy; showing as is.");
                data
            }
        };
        Ok(io::stdout().write_all(&result)?)
    }
}

/// Through the AgeIdentities container, so the anchored, namespaced git-config
/// lookup is shared with the rest of the CLI: a bare `list_config("identity")`
/// matched any entry whose name contained "identity".
fn identity_paths<C: Context>(ctx: &C) -> Result<Vec<String>> {
    Ok(ctx
        .age_identities()
        .list()?
        .into_iter()
        .map(|i| i.path)
        .collect())
}

/// Every identity at hand: configured files, `GIT_AGECRYPT_IDENTITY` and
/// what each identityCommand prints.
pub(crate) fn identities_at_hand<C: Context>(ctx: &C) -> Result<Identities> {
    let mut ids = age::load_identities(&identity_paths(ctx)?)?;
    if let Some(text) = ctx.identity_env() {
        ids.extend(age::identities_from_text(&text).context(IDENTITY_ENV)?);
    }
    for command in ctx.identity_commands()? {
        let printed = run_identity_command(&command)?;
        ids.extend(
            age::identities_from_text(printed.expose_secret())
                .with_context(|| format!("identityCommand {command:?} output"))?,
        );
    }
    Ok(ids)
}

/// The shell git itself runs filter commands through: `sh -c` on unix and
/// `cmd /C` on Windows, where no `sh` can be assumed on PATH.
fn shell_command(command: &str) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut c = Command::new("cmd");
        c.arg("/C").raw_arg(command);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.arg("-c").arg(command);
        c
    }
}

/// Run an `identityCommand` and return what it printed. stderr stays attached
/// so a secret store can still talk to the user (unlock prompts). The output
/// is key material: it is zeroed when dropped.
fn run_identity_command(command: &str) -> Result<SecretString> {
    let out = shell_command(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("cannot run identityCommand {command:?}"))?;
    if !out.status.success() {
        bail!("identityCommand {command:?} failed ({})", out.status);
    }
    let text = String::from_utf8(out.stdout).context("identityCommand output is not UTF-8")?;
    Ok(SecretString::from(text))
}

/// In-memory `Context` and `Repository` for the filter tests here and in
/// `process.rs`. Only what `clean_bytes` / `smudge_bytes` reach is
/// implemented; the rest panics so a new dependency on the repo shows up.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::config::{AgeIdentity, AppConfig, Container};
    use crate::ctx::{Context as CtxTrait, Seen};
    use crate::git;
    use ::age::secrecy::ExposeSecret;
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;

    pub(crate) struct TestRepo {
        pub workdir: PathBuf,
        pub gitdir: PathBuf,
        pub head: RefCell<HashMap<PathBuf, Vec<u8>>>,
        pub index: RefCell<HashMap<PathBuf, Vec<u8>>>,
        /// Paths whose HEAD lookup fails like an unreadable object store.
        pub broken: RefCell<HashSet<PathBuf>>,
    }

    impl git::Repository for TestRepo {
        fn workdir(&self) -> &Path {
            &self.workdir
        }
        fn path(&self) -> &Path {
            &self.gitdir
        }
        fn has_blob(&self, _: &[u8]) -> git::Result<bool> {
            Ok(false)
        }

        fn get_index_contents(&self, path: &Path) -> git::Result<Vec<u8>> {
            let rel = path.strip_prefix(&self.workdir).unwrap_or(path);
            self.index
                .borrow()
                .get(rel)
                .cloned()
                .ok_or_else(|| git::Error::NotExist(rel.display().to_string()))
        }

        fn get_file_contents(&self, path: &Path) -> git::Result<Vec<u8>> {
            let rel = path.strip_prefix(&self.workdir).unwrap_or(path);
            if self.broken.borrow().contains(rel) {
                return Err(git::Error::Other(anyhow::anyhow!(
                    "object store unreadable"
                )));
            }
            self.head
                .borrow()
                .get(rel)
                .cloned()
                .ok_or_else(|| git::Error::NotExist(rel.display().to_string()))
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
        fn list_config(&self, _: &str) -> git::Result<Vec<String>> {
            unimplemented!()
        }
        fn set_config(&self, _: &str, _: &str) -> git::Result<()> {
            unimplemented!()
        }
        fn remove_config_section(&self, _: &str) -> git::Result<()> {
            unimplemented!()
        }
    }

    pub(crate) struct StaticIdentities {
        pub paths: Vec<String>,
    }

    impl Container for StaticIdentities {
        type Item = AgeIdentity;
        fn add(&mut self, _: Self::Item) -> crate::config::Result<()> {
            unimplemented!()
        }
        fn remove(&mut self, _: Self::Item) -> crate::config::Result<()> {
            unimplemented!()
        }
        fn list(&self) -> crate::config::Result<Vec<Self::Item>> {
            Ok(self
                .paths
                .iter()
                .cloned()
                .map(|p| AgeIdentity { path: p })
                .collect())
        }
    }

    pub(crate) struct TestContext {
        pub repo: TestRepo,
        pub cache: RefCell<HashMap<PathBuf, CacheEntry>>,
        pub plain: RefCell<HashMap<Vec<u8>, Seen>>,
        /// Wired by `on`: keeps plaintext, passes ciphertext through keyless.
        pub on: bool,
        pub identities: Vec<String>,
        pub identity_commands: Vec<String>,
        pub config_path: PathBuf,
    }

    impl CtxTrait for TestContext {
        type Repo = TestRepo;
        fn repo(&self) -> &Self::Repo {
            &self.repo
        }

        fn store_cache(&self, path: &Path, entry: &CacheEntry) -> Result<()> {
            self.cache
                .borrow_mut()
                .insert(path.to_path_buf(), entry.clone());
            Ok(())
        }

        fn load_cache(&self, path: &Path) -> Result<Option<CacheEntry>> {
            Ok(self.cache.borrow().get(path).cloned())
        }

        fn cached_plaintext_hashes(&self) -> Result<std::collections::HashSet<[u8; 32]>> {
            Ok(self
                .cache
                .borrow()
                .values()
                .map(|e| e.plaintext_hash)
                .collect())
        }

        fn current_exe(&self) -> Result<String> {
            unimplemented!()
        }
        fn remove_sidecar_files(&self) -> Result<()> {
            unimplemented!()
        }

        fn store_plain(
            &self,
            ciphertext: &[u8],
            recipients: [u8; 32],
            plaintext: &[u8],
        ) -> Result<()> {
            self.plain
                .borrow_mut()
                .insert(ciphertext.to_vec(), (recipients, plaintext.to_vec()));
            Ok(())
        }

        fn load_plain(&self, ciphertext: &[u8]) -> Result<Option<Seen>> {
            Ok(self.plain.borrow().get(ciphertext).cloned())
        }

        fn wired_by_on(&self) -> Result<bool> {
            Ok(self.on)
        }

        fn age_identities(&self) -> Box<dyn Container<Item = AgeIdentity> + '_> {
            Box::new(StaticIdentities {
                paths: self.identities.clone(),
            })
        }

        fn identity_commands(&self) -> Result<Vec<String>> {
            Ok(self.identity_commands.clone())
        }

        // The developer's own environment must not reach the fixture.
        fn identity_env(&self) -> Option<String> {
            None
        }

        fn pinned_policy(&self) -> Result<Option<String>> {
            Ok(None)
        }

        fn plugin_dirs(&self) -> Result<Vec<String>> {
            Ok(vec![])
        }

        fn config(&self) -> Result<AppConfig> {
            Ok(AppConfig::load(&self.config_path, &self.repo.workdir)?)
        }
    }

    /// The path the fixture's toml grants to its own key.
    pub(crate) const FOO: &str = "secrets/foo";

    #[allow(deprecated)] // classic keys stay covered, see `age::load_public_keys`
    pub(crate) fn keypair() -> (::age::x25519::Identity, String, String) {
        let id = ::age::x25519::Identity::generate();
        let public = id.to_public().to_string();
        let secret = id.to_string().expose_secret().to_string();
        (id, public, secret)
    }

    /// A command for the platform shell that prints `path`.
    pub(crate) fn print_file_command(path: &Path) -> String {
        if cfg!(windows) {
            format!("type \"{}\"", path.display())
        } else {
            format!("cat \"{}\"", path.display())
        }
    }

    pub(crate) struct Fixture {
        pub dir: assert_fs::TempDir,
        pub cmd: CommandContext<TestContext>,
        pub public_key: String,
        pub identity_path: PathBuf,
    }

    impl Fixture {
        pub(crate) fn new() -> Self {
            let dir = assert_fs::TempDir::new().unwrap();
            let workdir = dir.path().to_path_buf();
            let gitdir = workdir.join(".git");
            std::fs::create_dir_all(&gitdir).unwrap();
            std::fs::create_dir_all(workdir.join("secrets")).unwrap();

            let (_id, public_key, secret) = keypair();
            let identity_path = workdir.join("test.key");
            std::fs::write(&identity_path, &secret).unwrap();

            // Recipients for secrets/foo come from the committed toml.
            let config_path = workdir.join("git-agecrypt.toml");
            std::fs::write(workdir.join(FOO), "").unwrap();
            let toml = format!("[config]\n\"{FOO}\" = [\"{public_key}\"]\n");
            std::fs::write(&config_path, toml).unwrap();

            let ctx = TestContext {
                repo: TestRepo {
                    workdir: workdir.clone(),
                    gitdir,
                    head: RefCell::new(HashMap::new()),
                    index: RefCell::new(HashMap::new()),
                    broken: RefCell::new(HashSet::new()),
                },
                cache: RefCell::new(HashMap::new()),
                plain: RefCell::new(HashMap::new()),
                on: false,
                identities: vec![identity_path.to_string_lossy().into_owned()],
                identity_commands: vec![],
                config_path,
            };
            Self {
                dir,
                cmd: CommandContext::new(ctx),
                public_key,
                identity_path,
            }
        }

        pub(crate) fn target(&self, rel: &str) -> PathBuf {
            self.cmd.ctx.repo.workdir.join(rel)
        }

        pub(crate) fn cache_entry(&self, plain: &[u8], recipients: [u8; 32], ciphertext: &[u8]) {
            self.cmd.ctx.cache.borrow_mut().insert(
                self.target(FOO),
                CacheEntry {
                    plaintext_hash: *blake3::hash(plain).as_bytes(),
                    recipients,
                    ciphertext: ciphertext.to_vec(),
                },
            );
        }

        pub(crate) fn cached(&self, rel: &str) -> Option<CacheEntry> {
            self.cmd.ctx.cache.borrow().get(&self.target(rel)).cloned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn clean_reuses_cache_while_plaintext_and_recipients_match() {
        // The hot path that keeps `git status` cheap on unchanged files.
        let fx = Fixture::new();
        fx.cache_entry(
            b"hello",
            cache::recipients_fingerprint(std::slice::from_ref(&fx.public_key)),
            b"CACHED",
        );
        let out = fx
            .cmd
            .clean_bytes(Path::new(FOO), b"hello".to_vec())
            .unwrap();
        assert_eq!(out, b"CACHED");
    }

    #[test]
    fn clean_upgrades_an_entry_with_unknown_recipients() {
        // smudge stores UNKNOWN_RECIPIENTS when the toml has no entry yet;
        // the next clean serves it and records the real fingerprint.
        let fx = Fixture::new();
        fx.cache_entry(b"hello", cache::UNKNOWN_RECIPIENTS, b"CACHED");
        let out = fx
            .cmd
            .clean_bytes(Path::new(FOO), b"hello".to_vec())
            .unwrap();
        assert_eq!(out, b"CACHED");
        let fp = cache::recipients_fingerprint(std::slice::from_ref(&fx.public_key));
        assert_eq!(fx.cached(FOO).unwrap().recipients, fp);
    }

    #[test]
    fn clean_re_encrypts_when_recipients_changed() {
        // Same plaintext, cached under another recipient set: reusing it would
        // keep encrypting to a removed key.
        let fx = Fixture::new();
        fx.cache_entry(b"hello", [9; 32], b"OLD-RECIPIENTS");
        let out = fx
            .cmd
            .clean_bytes(Path::new(FOO), b"hello".to_vec())
            .unwrap();
        assert_ne!(out, b"OLD-RECIPIENTS");
        assert!(out.starts_with(b"age-encryption.org/v1"));
    }

    #[test]
    fn clean_encrypts_and_caches_without_head_or_cache() {
        let fx = Fixture::new();
        let out = fx
            .cmd
            .clean_bytes(Path::new(FOO), b"plain".to_vec())
            .unwrap();
        assert!(out.starts_with(b"age-encryption.org/v1"));
        let cached = fx.cached(FOO).unwrap();
        assert_eq!(cached.ciphertext, out);
        assert_eq!(
            cached.recipients,
            cache::recipients_fingerprint(std::slice::from_ref(&fx.public_key))
        );
    }

    #[test]
    fn clean_reuses_head_when_it_decrypts_to_the_same_plaintext() {
        // Fresh checkout, no cache: the index must not churn.
        let fx = Fixture::new();
        let head_ct =
            age::encrypt(std::slice::from_ref(&fx.public_key), &mut &b"stable"[..]).unwrap();
        fx.cmd
            .ctx
            .repo
            .head
            .borrow_mut()
            .insert(PathBuf::from(FOO), head_ct.clone());
        let out = fx
            .cmd
            .clean_bytes(Path::new(FOO), b"stable".to_vec())
            .unwrap();
        assert_eq!(out, head_ct);
    }

    #[test]
    fn clean_re_encrypts_when_head_plaintext_differs() {
        let fx = Fixture::new();
        let head_ct = age::encrypt(std::slice::from_ref(&fx.public_key), &mut &b"old"[..]).unwrap();
        fx.cmd
            .ctx
            .repo
            .head
            .borrow_mut()
            .insert(PathBuf::from(FOO), head_ct.clone());
        let out = fx.cmd.clean_bytes(Path::new(FOO), b"new".to_vec()).unwrap();
        assert_ne!(out, head_ct);
        assert!(out.starts_with(b"age-encryption.org/v1"));
    }

    #[test]
    fn clean_propagates_head_read_errors() {
        // Anything but "not in HEAD" must surface, not silently re-encrypt.
        let fx = Fixture::new();
        fx.cmd
            .ctx
            .repo
            .broken
            .borrow_mut()
            .insert(PathBuf::from(FOO));
        let err = fx
            .cmd
            .clean_bytes(Path::new(FOO), b"x".to_vec())
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("object store unreadable"),
            "{err:#}"
        );
    }

    #[test]
    fn clean_fails_for_a_path_without_recipients() {
        let fx = Fixture::new();
        let err = fx
            .cmd
            .clean_bytes(Path::new("secrets/unlisted"), b"x".to_vec())
            .unwrap_err();
        assert!(format!("{err:#}").contains("No public key"), "{err:#}");
    }

    #[test]
    fn smudge_caches_with_the_current_recipients() {
        let fx = Fixture::new();
        let ct = age::encrypt(std::slice::from_ref(&fx.public_key), &mut &b"secret"[..]).unwrap();
        let out = fx.cmd.smudge_bytes(Path::new(FOO), ct).unwrap();
        assert_eq!(out, b"secret");
        assert_eq!(
            fx.cached(FOO).unwrap().recipients,
            cache::recipients_fingerprint(std::slice::from_ref(&fx.public_key))
        );
    }

    #[test]
    fn smudge_marks_recipients_unknown_when_the_toml_has_no_entry() {
        // A checkout before the toml lists the path: cache it anyway, and let
        // the next clean fill in the fingerprint.
        let fx = Fixture::new();
        let ct = age::encrypt(std::slice::from_ref(&fx.public_key), &mut &b"secret"[..]).unwrap();
        let out = fx
            .cmd
            .smudge_bytes(Path::new("secrets/unlisted"), ct)
            .unwrap();
        assert_eq!(out, b"secret");
        assert_eq!(
            fx.cached("secrets/unlisted").unwrap().recipients,
            cache::UNKNOWN_RECIPIENTS
        );
    }

    #[test]
    fn smudge_names_the_fix_for_crlf_rewritten_ciphertext() {
        let fx = Fixture::new();
        let err = fx
            .cmd
            .smudge_bytes(
                Path::new(FOO),
                b"age-encryption.org/v1\r\n-> X25519 a\r\n".to_vec(),
            )
            .unwrap_err();
        assert!(format!("{err:#}").contains("-text"), "{err:#}");
    }

    #[test]
    fn smudge_rejects_plaintext() {
        let fx = Fixture::new();
        let err = fx
            .cmd
            .smudge_bytes(Path::new(FOO), b"not encrypted".to_vec())
            .unwrap_err();
        assert!(format!("{err:#}").contains("isn't encrypted"), "{err:#}");
    }

    #[test]
    fn textconv_decrypts_ciphertext_and_passes_plaintext_through() {
        let fx = Fixture::new();
        let ct = age::encrypt(std::slice::from_ref(&fx.public_key), &mut &b"secret"[..]).unwrap();
        let enc = fx.dir.path().join("enc.age");
        std::fs::write(&enc, ct).unwrap();
        fx.cmd.textconv(&enc).unwrap();
        // A working-copy file is plaintext already: shown as is, no error.
        let plain = fx.dir.path().join("plain.txt");
        std::fs::write(&plain, "plain").unwrap();
        fx.cmd.textconv(&plain).unwrap();
        assert!(fx.cmd.textconv(fx.dir.path().join("missing")).is_err());
    }

    #[test]
    fn get_identities_returns_configured_paths() {
        let fx = Fixture::new();
        let ids = identity_paths(&fx.cmd.ctx).unwrap();
        assert_eq!(ids.len(), 1);
        assert!(ids[0].ends_with("test.key"));
    }

    #[test]
    fn identity_command_supplies_the_identities() {
        // No identity file configured: the key comes from the command only.
        let mut fx = Fixture::new();
        fx.cmd.ctx.identities = vec![];
        fx.cmd.ctx.identity_commands = vec![print_file_command(&fx.identity_path)];
        let ct = age::encrypt(std::slice::from_ref(&fx.public_key), &mut &b"secret"[..]).unwrap();
        assert_eq!(fx.cmd.smudge_bytes(Path::new(FOO), ct).unwrap(), b"secret");
    }

    #[test]
    fn identity_command_failure_is_reported_once_per_process() {
        let mut fx = Fixture::new();
        fx.cmd.ctx.identities = vec![];
        fx.cmd.ctx.identity_commands = vec!["exit 1".to_owned()];
        let ct = age::encrypt(std::slice::from_ref(&fx.public_key), &mut &b"secret"[..]).unwrap();
        let first = fx.cmd.smudge_bytes(Path::new(FOO), ct.clone()).unwrap_err();
        assert!(
            format!("{first:#}").contains("identityCommand"),
            "{first:#}"
        );
        // The cached failure comes back identical instead of re-running.
        let second = fx.cmd.smudge_bytes(Path::new(FOO), ct).unwrap_err();
        assert_eq!(format!("{first:#}"), format!("{second:#}"));
    }

    #[test]
    fn identity_command_output_must_be_an_identity_file() {
        let mut fx = Fixture::new();
        fx.cmd.ctx.identities = vec![];
        fx.cmd.ctx.identity_commands = vec!["echo not-a-key".to_owned()];
        let ct = age::encrypt(std::slice::from_ref(&fx.public_key), &mut &b"secret"[..]).unwrap();
        let err = fx.cmd.smudge_bytes(Path::new(FOO), ct).unwrap_err();
        assert!(format!("{err:#}").contains("identityCommand"), "{err:#}");
    }

    #[test]
    fn run_identity_command_captures_stdout() {
        let out = run_identity_command("echo hi").unwrap();
        assert_eq!(out.expose_secret().trim(), "hi");
    }

    #[test]
    fn run_identity_command_reports_a_failing_command() {
        let err = run_identity_command("exit 3").unwrap_err();
        assert!(format!("{err:#}").contains("failed"), "{err:#}");
    }

    #[cfg(unix)]
    #[test]
    fn run_identity_command_rejects_non_utf8_output() {
        let err = run_identity_command("printf '\\377'").unwrap_err();
        assert!(format!("{err:#}").contains("not UTF-8"), "{err:#}");
    }
}

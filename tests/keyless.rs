// SPDX-License-Identifier: MPL-2.0

//! The key only in `GIT_AGECRYPT_IDENTITY`, for the one command a secret
//! manager filled it for: `on` decrypts, every later git command runs keyless.
#![cfg(unix)]

mod common;

use common::*;

fn unlocked_with_secrets() -> Repo {
    let r = Repo::new();
    r.use_env_key();
    ok(r.on_key(), "git-agecrypt on");
    r.commit_secrets();
    r
}

#[test]
fn on_without_a_key_refuses_and_stays_locked() {
    let r = unlocked_with_secrets();
    r.ac_ok(&["off"]);
    let out = r.on_in(&r.root);
    assert!(!out.status.success(), "on without any key must fail");
    assert!(stderr(&out).contains(IDENTITY_ENV), "{}", stderr(&out));
    assert!(r.read(A).starts_with(MAGIC), "a refused on left plaintext");
    ok(r.on_key(), "git-agecrypt on with the key");
    assert_eq!(r.read(A), b"payload-a\n");
}

#[test]
fn edits_commit_without_a_key() {
    let r = unlocked_with_secrets();
    let before = r.staged(A);
    r.write(A, "edited\n");
    r.git_ok(&["add", A]);
    r.git_ok(&["commit", "-q", "-m", "edit"]);
    let after = r.staged(A);
    assert!(
        after.starts_with(MAGIC),
        "an edit reached the index as plaintext"
    );
    assert_ne!(after, before, "the edit was not encrypted anew");
    assert!(r.git_ok(&["status", "--porcelain"]).is_empty());
}

#[test]
fn a_keyless_checkout_keeps_ciphertext_until_on() {
    let r = unlocked_with_secrets();
    r.git_ok(&["checkout", "-q", "-b", "side"]);
    r.write(A, "side\n");
    r.git_ok(&["commit", "-q", "-am", "side"]);
    let out = r.git(&["checkout", "-q", "main"]);
    ok(out.clone(), "keyless checkout");
    // The notice is for a terminal: captured stderr, as gitleaks reads it, stays empty.
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));
    assert_eq!(
        r.read(A),
        r.staged(A),
        "the file is not the index ciphertext"
    );
    assert!(
        r.git_ok(&["status", "--porcelain"]).is_empty(),
        "ciphertext looks dirty"
    );
    ok(r.on_key(), "git-agecrypt on again");
    assert_eq!(r.read(A), b"payload-a\n");
    assert!(r.git_ok(&["status", "--porcelain"]).is_empty());
}

#[test]
fn a_keyless_diff_shows_what_this_worktree_saw() {
    let r = unlocked_with_secrets();
    r.write(A, "second\n");
    let worktree = ok(r.git(&["diff", "--", A]), "keyless git diff");
    assert!(worktree.contains("-payload-a"), "{worktree}");
    assert!(worktree.contains("+second"), "{worktree}");
    r.git_ok(&["commit", "-q", "-am", "second"]);
    let out = r.git(&["log", "-p", "-1", "--", A]);
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));
    let keyless = ok(out, "keyless git log");
    assert!(keyless.contains("-payload-a"), "{keyless}");
    assert!(keyless.contains("+second"), "{keyless}");
}

#[test]
fn off_forgets_and_a_version_never_seen_names_the_missing_key() {
    let r = unlocked_with_secrets();
    r.write(A, "second\n");
    r.git_ok(&["commit", "-q", "-am", "second"]);
    r.ac_ok(&["off"]);
    assert!(!r.cache_dir().exists(), "off kept plaintext behind");
    // on decrypts only what HEAD holds: the first version was never seen since.
    ok(r.on_key(), "git-agecrypt on again");
    let keyless = ok(r.git(&["log", "-p", "-1", "--", A]), "keyless git log");
    assert!(keyless.contains("no key in this git command"), "{keyless}");
    assert!(keyless.contains("+second"), "{keyless}");
    let keyed = ok(
        r.git_key(&["log", "-p", "-1", "--", A]),
        "git log with the key",
    );
    assert!(keyed.contains("-payload-a"), "{keyed}");
}

#[test]
fn a_repin_learns_what_the_index_holds() {
    let r = unlocked_with_secrets();
    let held = r.staged(A);
    // As left by a version without the plaintext store: the index holds one
    // encryption of the plaintext, the cache another.
    std::fs::remove_dir_all(r.cache_dir().join("plain")).unwrap();
    ok(
        run_with_key(&r.root, bin(), &["rekey", A], Some(&r.key_text())),
        "rekey",
    );
    r.git_ok(&["reset", "-q", "--", A]);
    assert_eq!(r.staged(A), held);
    assert!(
        !r.git_ok(&["status", "--porcelain"]).is_empty(),
        "the setup no longer reproduces the stale cache"
    );
    ok(r.on_key(), "git-agecrypt on again");
    assert!(
        r.git_ok(&["status", "--porcelain"]).is_empty(),
        "on did not learn the index plaintext"
    );
    assert_eq!(r.read(A), b"payload-a\n");
}

#[test]
fn another_encryption_of_the_same_plaintext_is_no_change() {
    let r = unlocked_with_secrets();
    let held = r.staged(A);
    // rekey leaves a second ciphertext of the same plaintext in the cache;
    // putting the first back in the index must not read as an edit.
    ok(
        run_with_key(&r.root, bin(), &["rekey", A], Some(&r.key_text())),
        "rekey",
    );
    assert_ne!(r.staged(A), held, "rekey kept the ciphertext");
    r.git_ok(&["reset", "-q", "--", A]);
    r.settle();
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(30);
    std::fs::File::options()
        .write(true)
        .open(r.root.join(A))
        .unwrap()
        .set_modified(past)
        .unwrap();
    assert!(
        r.git_ok(&["status", "--porcelain"]).is_empty(),
        "the same plaintext reads as a change"
    );
    assert_eq!(r.staged(A), held);
}

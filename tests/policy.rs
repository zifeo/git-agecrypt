// SPDX-License-Identifier: MPL-2.0

//! The policy is one file, git-agecrypt.toml: key names, [policy], and a
//! closing [signature]. These pin its format and the refusals around it.

// sh identityCommands, ssh-keygen signers and includeIf on POSIX paths.
#![cfg(unix)]

mod common;

use std::{fs, path::Path};

use common::*;

fn toml(r: &Repo) -> String {
    fs::read_to_string(r.root.join("git-agecrypt.toml")).unwrap()
}

fn public(key_file: &Path) -> String {
    let id: age::x25519::Identity = fs::read_to_string(key_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    id.to_public().to_string()
}

fn opens(blob: &[u8], key_file: &Path) -> bool {
    let id: age::x25519::Identity = fs::read_to_string(key_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    age::decrypt(&id, blob).is_ok()
}

fn verify(r: &Repo) -> std::process::Output {
    r.ac(&["verify", "--trust", r.trust().to_str().unwrap()])
}

#[test]
fn the_policy_is_one_file_signed_last() {
    let r = Repo::new();
    let t = toml(&r);
    assert!(t.contains("[policy]"), "{t}");
    assert!(
        t.contains("[signature]\nssh = \"\"\"\n-----BEGIN SSH SIGNATURE-----"),
        "{t}"
    );
    assert!(t.ends_with("-----END SSH SIGNATURE-----\n\"\"\"\n"), "{t}");
    assert!(!r.root.join("git-agecrypt.version").exists());
    assert!(!r.root.join("git-agecrypt.toml.sig").exists());
    let out = ok(verify(&r), "verify");
    assert!(out.contains("policy v1 signed by owner@test"), "{out}");
}

#[test]
fn anything_after_the_signature_is_refused() {
    let r = Repo::new();
    r.write(
        "git-agecrypt.toml",
        &format!("{}[extra]\nx = 1\n", toml(&r)),
    );
    let out = r.on_in(&r.root);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("only the signature may follow"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn an_edit_above_the_signature_voids_it() {
    let r = Repo::new();
    r.add_unsigned_recipient("ring-b/**");
    let out = verify(&r);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("does not match"), "{}", stderr(&out));
}

#[test]
fn key_names_stand_for_their_keys_and_edits_keep_comments() {
    let r = Repo::new();
    let (a, b) = (r.outside("a.key"), r.outside("b.key"));
    let commented = toml(&r).replacen("[config]", "# rings list people\n[config]", 1);
    r.write("git-agecrypt.toml", &commented);
    r.ac_ok(&[
        "config",
        "add",
        "--name",
        "teo",
        "-r",
        &public(&a),
        "-p",
        "ring-b/**",
    ]);
    r.ac_ok(&["config", "remove", "-r", &public(&b), "-p", "ring-b/**"]);
    let t = toml(&r);
    assert!(t.contains("# rings list people"), "{t}");
    assert!(t.contains(&format!("teo = \"{}\"", public(&a))), "{t}");
    assert!(t.contains("\"ring-b/**\" = [\"teo\"]"), "{t}");
    assert!(t.contains("[policy]") && !t.contains("[signature]"), "{t}");
    r.ac_ok(&["sign"]);
    r.on();
    r.write(B, "payload-b\n");
    r.git_ok(&["add", B]);
    let blob = r.staged(B);
    assert!(blob.starts_with(MAGIC));
    assert!(opens(&blob, &a), "teo's key must open ring-b");
    assert!(!opens(&blob, &b), "b's key was removed from ring-b");
}

#[test]
fn an_unknown_key_name_is_refused_at_sign() {
    let r = Repo::new();
    let b = public(&r.outside("b.key"));
    r.write("git-agecrypt.toml", &toml(&r).replace(&b, "nobody"));
    let out = r.ac(&["sign"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("unknown key name 'nobody'"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_ring_mixing_classic_and_post_quantum_keys_is_refused_at_sign() {
    let r = Repo::new();
    let a = public(&r.outside("a.key"));
    r.write(
        "git-agecrypt.toml",
        &toml(&r).replace(&a, &format!("{a}\", \"{PQ}")),
    );
    let out = r.ac(&["sign"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("can't be combined with classic"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn verify_refuses_a_rollback_like_on() {
    let r = Repo::new();
    r.on();
    r.add_unsigned_recipient("ring-b/**");
    r.ac_ok(&["sign"]);
    r.on();
    r.git_ok(&["checkout", "HEAD", "--", "git-agecrypt.toml"]);
    let out = verify(&r);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("rollback"), "{}", stderr(&out));
}

#[test]
fn a_key_name_spelled_like_a_recipient_is_refused() {
    let r = Repo::new();
    let (a, b) = (public(&r.outside("a.key")), public(&r.outside("b.key")));
    let hijack = format!("[keys]\n\"{a}\" = \"{b}\"\n\n[config]");
    r.write(
        "git-agecrypt.toml",
        &toml(&r).replacen("[config]", &hijack, 1),
    );
    let out = r.ac(&["sign"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("not a recipient"), "{}", stderr(&out));
}

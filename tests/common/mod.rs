// SPDX-License-Identifier: MPL-2.0

//! Shared fixture: a repo with two rings, native keys, a throwaway SSH
//! signer, keys and trust anchor outside the repo.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, SystemTime};

use age::secrecy::ExposeSecret;
use assert_fs::TempDir;
use duct::cmd;

pub const A: &str = "ring-a/secret.txt";
pub const B: &str = "ring-b/secret.txt";
pub const MAGIC: &[u8] = b"age-encryption.org/v1";

/// A throwaway post-quantum recipient (public half only).
pub const PQ: &str = "age1pq18kz5tt9pxljm0nywy2qst6jnr5cy7l45ph0vrv5cxakjymx050j4w5p8c9upkrf3kp0ranypywpma5gu5zwnjk6fsedrukpddd5fjsw8v4tu200guumgg4v99at2ewyypdhtz86yvdsry2jlzaf69al6ny20vsuavp2r09sjj9ypsldv4xtrk08zg7q5v2ewlsvsywp2d992gr83zq7cacyj9f4nnkppqy8qysvgqmr4t6nnqcpp2z6xw3c7xcc6dz97pw9vw3c5d8nk4hayjqsftsmzw27pardh6nxtqhqxtxenz4fzhcykgd98gwz829v3qy2cz97mkq3xx0uvt62j4u9n0pwsq7ja5gzlx8mmfrcxtyrkjhemm38jr93dfyum0pxrtucjqqykwflxvlq2yemrav5qyrep437dvv980stzt0k9atx4q09vwjlj56hh0q4gsuzqwef33gq9jw3cl33ln4djr0vhsn0me6tnjzuvjchxtwa5hljzgldzh0rjscnr83c0usr8xxs4rudu3xezj2gezmyqeejyttur9temsrzl9yxl55h027stypynwlgrrgszje5sze3hgvfk3rcm9casvr6q2j3e6eglrsfq69s933f3990a4d9yk6ycuaezwl6us24npguujnjncpt6rkya50tmvx7qflc89puecak853mak66j5sext3cxkuyxr9898pd3n4sce5jurlqsnyc0ryz96s5538etv3e9ylexpt8lxcre0k2c5yu2muvpsvp24s7yqg5ghvv4t65twrsgqnyzs8angz7kma2cd6fmw0jf4csq2yv75tqvqeg4qaeye3x4d6zkknvyt08xwxukhpf9twu5pjyk8wupusaudft3y5q3lclgtkmdhxxa7au56astpcz6hsgcp2pttvf6vfecpznw3kd23v5nfp2swkpz5vttfq9vx63ve4l6sv6hqxfte0p8eq3llsupvda5w065djmmhywn6qx0q5tntnquqzqu82v8g7e8tuvdfjfxm2rzke3updg2xdreq547skemmeexkg428thcgvhzhx32k8kzxlqx2grj2eaxs9cr4d54r2q40l22gaxff3vtqj74kvxrw3quc2yfqv78ycgvwfkjshxrpxdn9ly9yexyhwjgmww9fxxt8ax95p6nwg39qvfhzww54j6qcp7pckjy3993r887dsk8ykdxug38z38r8tcc0quhtz524c9gm3v6trn98drly5zqp2zk29mc7zc8rul63jw956pxjp0tkgsyxajugqsugc2l8qnw49hhm7u7kv4x4au3qzlfqnykzqydrrq9dy2ht3d82ytjkxmcgekq45gg677yrk2qe930yrqzs7aha9k90u32zg84w5wfjxaffj8qhdyrhvz26scj9wqfw22xspc502aaaq3h9ujxhzd940me5u944nzf0vn260u64s90k7asquuy4x6hz2d4uxp3p2ulv7jtk9sdy2js4mpeta9mgd57gn44u7g6g7jdk59y8arjx93tc9umw74x7ejrzgtfd7wucpw9qx0exxam2jacs4ekm5umk470vzqkq6xr844nkeec3uq2wrct2hqzv96twuut3z6kewz4hrj7jkqpcfupryelpnruw7mu99lzx3vfq7mk7q3a99n5lrlp3z4tkmc4lqwrcc6e8p2nkvgg5vhj55dnlsdp234pqly6eefqk2epxm40y0zy5kd2vqv2f5nkhx8yx0vdxy0dgaj5fhf9f2s38wcy90uhjcg6fde4t35k6sfh2zkz5murjskdr5eq90akx8egw954xrcy5alwh0ksxu9px0ajw0l62g6ne28y2zgeffa5whyq8w2vk4dnccgntl63wdx8vw94g69fjg03ul02kyqanxdfxpgtu0gehqqj5t3kgpj7pchq00ar";

pub fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_git-agecrypt"))
}

pub struct Repo {
    pub dir: TempDir,
    pub root: PathBuf,
}

/// Holds the identity file text itself, as a secret manager fills it.
pub const IDENTITY_ENV: &str = "GIT_AGECRYPT_IDENTITY";

pub fn run_in<P: duct::IntoExecutablePath>(dir: &Path, program: P, args: &[&str]) -> Output {
    run_with_key(dir, program, args, None)
}

/// The caller's own key never leaks in: only `key` reaches the command.
pub fn run_with_key<P: duct::IntoExecutablePath>(
    dir: &Path,
    program: P,
    args: &[&str],
    key: Option<&str>,
) -> Output {
    let c = cmd(program, args).dir(dir).env("GIT_CONFIG_NOSYSTEM", "1");
    // duct applies the outermost call first: never both on one expression.
    let c = match key {
        Some(key) => c.env(IDENTITY_ENV, key),
        None => c.env_remove(IDENTITY_ENV),
    };
    c.stdout_capture()
        .stderr_capture()
        .unchecked()
        .run()
        .unwrap()
}

pub fn ok(out: Output, what: &str) -> String {
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[allow(deprecated)] // classic x25519 keys, as existing repositories hold
pub fn age_key(path: &Path) -> String {
    let id = age::x25519::Identity::generate();
    fs::write(path, format!("{}\n", id.to_string().expose_secret())).unwrap();
    id.to_public().to_string()
}

impl Repo {
    pub fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("repo");
        fs::create_dir(&root).unwrap();
        let repo = Self { dir, root };
        repo.git_ok(&["init", "-q", "--initial-branch=main"]);
        let owner = repo.outside("owner");
        ok(
            run_in(
                repo.dir.path(),
                "ssh-keygen",
                &[
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "owner",
                    "-f",
                    owner.to_str().unwrap(),
                ],
            ),
            "ssh-keygen",
        );
        let pubkey = fs::read_to_string(owner.with_extension("pub")).unwrap();
        let fields: Vec<&str> = pubkey.split_whitespace().collect();
        fs::create_dir(repo.trust()).unwrap();
        fs::write(
            repo.trust().join("allowed_signers"),
            format!("owner@test {} {}\n", fields[0], fields[1]),
        )
        .unwrap();
        let pub_a = age_key(&repo.outside("a.key"));
        let pub_b = age_key(&repo.outside("b.key"));
        let identity = format!(
            "cat '{}' '{}'",
            repo.outside("a.key").display(),
            repo.outside("b.key").display()
        );
        for (key, value) in [
            ("user.email", "test@example.com"),
            ("user.name", "Test"),
            ("commit.gpgsign", "false"),
            ("gpg.format", "ssh"),
            ("gpg.ssh.program", "ssh-keygen"),
            ("user.signingkey", owner.to_str().unwrap()),
            ("git-agecrypt.config.identityCommand", identity.as_str()),
        ] {
            repo.git_ok(&["config", key, value]);
        }
        repo.write(
            ".gitattributes",
            "ring-a/** filter=git-agecrypt diff=git-agecrypt\nring-b/** filter=git-agecrypt diff=git-agecrypt\n",
        );
        repo.write(
            "git-agecrypt.toml",
            &format!("[config]\n\"ring-a/**\" = [\"{pub_a}\"]\n\"ring-b/**\" = [\"{pub_b}\"]\n"),
        );
        repo.ac_ok(&["sign"]);
        repo.git_ok(&["add", ".gitattributes", "git-agecrypt.toml"]);
        repo.git_ok(&["commit", "-q", "-m", "rings"]);
        repo
    }

    pub fn outside(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn trust(&self) -> PathBuf {
        self.outside("trust")
    }

    pub fn git_in(&self, dir: &Path, args: &[&str]) -> Output {
        run_in(dir, "git", args)
    }

    pub fn git(&self, args: &[&str]) -> Output {
        self.git_in(&self.root, args)
    }

    pub fn git_ok(&self, args: &[&str]) -> String {
        ok(self.git(args), &format!("git {args:?}"))
    }

    pub fn ac_in(&self, dir: &Path, args: &[&str]) -> Output {
        run_in(dir, bin(), args)
    }

    pub fn ac(&self, args: &[&str]) -> Output {
        self.ac_in(&self.root, args)
    }

    pub fn ac_ok(&self, args: &[&str]) -> String {
        ok(self.ac(args), &format!("git-agecrypt {args:?}"))
    }

    pub fn on_in(&self, dir: &Path) -> Output {
        self.ac_in(dir, &["on", "--trust", self.trust().to_str().unwrap()])
    }

    pub fn on(&self) -> String {
        ok(self.on_in(&self.root), "git-agecrypt on")
    }

    pub fn write(&self, rel: &str, contents: &str) {
        let p = self.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, contents).unwrap();
    }

    pub fn read(&self, rel: &str) -> Vec<u8> {
        fs::read(self.root.join(rel)).unwrap()
    }

    pub fn staged(&self, rel: &str) -> Vec<u8> {
        self.git(&["cat-file", "blob", &format!(":{rel}")]).stdout
    }

    pub fn commit_secrets(&self) {
        self.write(A, "payload-a\n");
        self.write(B, "payload-b\n");
        self.git_ok(&["add", A, B]);
        self.git_ok(&["commit", "-q", "-m", "secrets"]);
    }

    /// Stat-clean, non-racy index entries, as after a real pause: within the
    /// same second git re-reads content, which hides refresh bugs.
    pub fn settle(&self) {
        let past = SystemTime::now() - Duration::from_secs(60);
        for rel in [A, B] {
            let f = fs::File::options()
                .write(true)
                .open(self.root.join(rel))
                .unwrap();
            f.set_modified(past).unwrap();
        }
        self.git_ok(&["update-index", "--refresh"]);
    }

    #[allow(deprecated)] // classic x25519 keys, as existing repositories hold
    pub fn add_unsigned_recipient(&self, ring: &str) {
        let stranger = age::x25519::Identity::generate().to_public().to_string();
        let toml = fs::read_to_string(self.root.join("git-agecrypt.toml")).unwrap();
        let toml = toml.replace(
            &format!("\"{ring}\" = [\""),
            &format!("\"{ring}\" = [\"{stranger}\", \""),
        );
        self.write("git-agecrypt.toml", &toml);
    }

    /// Both ring keys as one identity file, the way Lade hands them over.
    pub fn key_text(&self) -> String {
        let a = fs::read_to_string(self.outside("a.key")).unwrap();
        let b = fs::read_to_string(self.outside("b.key")).unwrap();
        format!("{a}{b}")
    }

    /// Drop identityCommand: the key then exists only where a command gets it.
    pub fn use_env_key(&self) {
        self.git_ok(&["config", "--unset", "git-agecrypt.config.identityCommand"]);
    }

    pub fn git_key(&self, args: &[&str]) -> Output {
        run_with_key(&self.root, "git", args, Some(&self.key_text()))
    }

    pub fn on_key(&self) -> Output {
        let trust = self.trust();
        let args = ["on", "--trust", trust.to_str().unwrap()];
        run_with_key(&self.root, bin(), &args, Some(&self.key_text()))
    }

    pub fn cache_dir(&self) -> PathBuf {
        let gitdir = self.git_ok(&["rev-parse", "--absolute-git-dir"]);
        PathBuf::from(gitdir.trim()).join("git-agecrypt")
    }
}

//! A throwaway git repository holding a copy of `scripts/harness-quick.sh` and a justfile whose
//! `adlc-verify` recipe is a stub, so the script runs end to end without cargo.

// Each criterion file uses only the helpers it needs; the rest stay unused in any one build.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

pub struct Fixture {
    pub root: PathBuf,
}

/// What one run of the script printed and how it exited.
pub struct Run {
    pub stdout: String,
    pub stderr: String,
    pub code: Option<i32>,
}

impl Run {
    fn from(out: Output) -> Run {
        Run {
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            code: out.status.code(),
        }
    }

    pub fn first_line(&self) -> &str {
        self.stdout.lines().next().unwrap_or("")
    }
}

impl Fixture {
    /// A repository with one commit holding the script and a justfile whose `adlc-verify` recipe
    /// has `stub_body` as its body lines, each indented four spaces here.
    pub fn new(stub_body: &[&str]) -> Fixture {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("mhost-harness-quick-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("scripts")).expect("create fixture dir");
        let fixture = Fixture { root };

        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/harness-quick.sh");
        let body = fs::read(&script).unwrap_or_else(|e| panic!("cannot read {}: {e}", script.display()));
        fixture.write_bytes("scripts/harness-quick.sh", &body);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = fixture.root.join("scripts/harness-quick.sh");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod script");
        }

        let mut justfile = String::from("harness-quick base:\n    scripts/harness-quick.sh {{base}}\n\nadlc-verify:\n");
        for line in stub_body {
            justfile.push_str("    ");
            justfile.push_str(line);
            justfile.push('\n');
        }
        fixture.write("justfile", &justfile);

        fixture.git(&["init", "-q", "-b", "main"]);
        fixture.commit_all("initial");
        fixture
    }

    /// A stub `adlc-verify` that exits 0 and leaves the marker file `stub-ran` at the root.
    pub fn passing() -> Fixture {
        Fixture::new(&["@touch stub-ran"])
    }

    pub fn write(&self, rel: &str, content: &str) {
        self.write_bytes(rel, content.as_bytes());
    }

    pub fn write_bytes(&self, rel: &str, content: &[u8]) {
        let path = self.root.join(rel);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).expect("create parent dir");
        }
        fs::write(&path, content).unwrap_or_else(|e| panic!("cannot write {}: {e}", path.display()));
    }

    pub fn remove(&self, rel: &str) {
        fs::remove_file(self.root.join(rel)).expect("remove file");
    }

    pub fn exists(&self, rel: &str) -> bool {
        self.root.join(rel).exists()
    }

    /// Runs git in the fixture, isolated from the operator's global and system config (signing,
    /// hooks), and panics on failure.
    pub fn git(&self, args: &[&str]) -> String {
        let out = isolated(Command::new("git"))
            .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
            .args(["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"])
            .args(args)
            .current_dir(&self.root)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub fn commit_all(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
    }

    pub fn head(&self) -> String {
        self.git(&["rev-parse", "HEAD"]).trim().to_string()
    }

    /// `scripts/harness-quick.sh <args>` from the fixture root.
    pub fn script(&self, args: &[&str]) -> Run {
        self.script_in("", args)
    }

    /// `scripts/harness-quick.sh <args>` from `subdir` (relative to the root, created if missing).
    pub fn script_in(&self, subdir: &str, args: &[&str]) -> Run {
        let dir = self.root.join(subdir);
        fs::create_dir_all(&dir).expect("create subdir");
        let out = isolated(Command::new(self.root.join("scripts/harness-quick.sh")))
            .args(args)
            .current_dir(dir)
            .output()
            .expect("run scripts/harness-quick.sh");
        Run::from(out)
    }

    /// `just harness-quick <base>` from `subdir` (relative to the root, created if missing).
    pub fn just_in(&self, subdir: &str, base: &str) -> Run {
        let dir = self.root.join(subdir);
        fs::create_dir_all(&dir).expect("create subdir");
        let out = isolated(Command::new("just"))
            .args(["harness-quick", base])
            .current_dir(dir)
            .output()
            .expect("run just");
        Run::from(out)
    }

    pub fn just(&self, base: &str) -> Run {
        self.just_in("", base)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn isolated(mut cmd: Command) -> Command {
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("LC_ALL", "C");
    cmd
}

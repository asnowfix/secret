#!/usr/bin/env python3
"""Integration test for git-credential-secret next to Git Credential Manager (GCM)
on Windows, against the REAL Credential Manager.

Usage: python3 -I scripts/git-credential-windows-integration.py

Both helpers keep credentials in Windows Credential Manager, and GCM is what
Git for Windows configures by default (`credential.helper = manager`). This
checks that git-credential-secret, driven by real `git credential fill/approve/
reject`, works on its own and does not disturb, or get disturbed by, GCM for
the same host and user.

It builds the helper from this checkout into a temporary directory, puts that
first on PATH for this run only, and uses a throwaway host named
secret-itest-<random>.invalid with random fake passwords. It ignores your git
configuration (GIT_CONFIG_GLOBAL and GIT_CONFIG_NOSYSTEM), never prompts, and
removes what it created. Output names no real entry and holds no secret.

Needs git, go and, for the GCM checks, Git Credential Manager (bundled with Git
for Windows). Without GCM those checks are skipped. Exit status is 1 if a check
failed.
"""

import atexit
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
TAG = "secret-itest-" + secrets.token_hex(4)
HOST = TAG + ".invalid"
USER = "itest-user"
USER2 = "itest-other"
results: list[tuple[str, str]] = []
passwords: list[str] = []
tmp = pathlib.Path(tempfile.mkdtemp(prefix=TAG + "-"))


def redact(text: str) -> str:
    for value in passwords:
        text = text.replace(value, "<redacted>")
    return text.strip()


def record(status: str, name: str, detail: str = "") -> bool:
    results.append((status, name))
    print(f"{status}  {name}" + (f": {redact(detail)}" if detail and status != "PASS" else ""), flush=True)
    return status != "FAIL"


def check(name: str, ok: bool, detail: str = "") -> bool:
    return record("PASS" if ok else "FAIL", name, detail)


def new_password() -> str:
    value = "p" + secrets.token_urlsafe(18)
    passwords.append(value)
    return value


def run(args: list[str], stdin: str = "", timeout: int = 120) -> tuple[int, str, str]:
    env = dict(os.environ)
    config = tmp / "gitconfig"
    config.touch()
    env.update(
        GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_NOSYSTEM="1",
        GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="false", GCM_CREDENTIAL_STORE="wincredman", GCM_PROVIDER="generic",
    )
    env.pop("GIT_ASKPASS", None)
    env.pop("SECRET_BACKEND", None)
    try:
        proc = subprocess.run(args, input=stdin, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    return proc.returncode, proc.stdout, proc.stderr


def request(user: str | None = USER, password: str | None = None) -> str:
    lines = ["protocol=https", f"host={HOST}"]
    if user:
        lines.append(f"username={user}")
    if password:
        lines.append(f"password={password}")
    return "\n".join(lines) + "\n\n"


def git_credential(action: str, helpers: list[str], stdin: str) -> tuple[int, str, str]:
    """`git credential <action>` with exactly these helpers, in order."""
    config = ["-c", "credential.helper="]
    for h in helpers:
        config += ["-c", f"credential.helper={h}"]
    return run(["git", *config, "credential", action], stdin)


def fill(helpers: list[str], user: str | None = USER) -> str | None:
    """The password git would use, or None if it found none."""
    code, out, _ = git_credential("fill", helpers, request(user))
    if code != 0:
        return None
    return next((l[len("password="):] for l in out.splitlines() if l.startswith("password=")), None)


def stored_targets() -> list[str]:
    _, out, _ = run(["cmdkey", "/list"])
    return [l.split("Target:", 1)[1].strip() for l in out.splitlines() if "Target:" in l and TAG in l]


def cleanup() -> None:
    for helper in ("manager", "secret"):
        if shutil.which("git"):
            for user in (USER, USER2, None):
                git_credential("reject", [helper], request(user))
    for target in stored_targets():
        name = target.split("target=", 1)[-1]
        run(["cmdkey", f"/delete:{name}"])
    shutil.rmtree(tmp, ignore_errors=True)


def build() -> bool:
    bin_dir = tmp / "bin"
    bin_dir.mkdir()
    code, _, err = run(["go", "build", "-C", str(ROOT), "-o", str(bin_dir / "git-credential-secret.exe"),
                        "./cmd/git-credential-secret"], timeout=900)
    if not check("build git-credential-secret", code == 0, err):
        return False
    os.environ["PATH"] = str(bin_dir) + os.pathsep + os.environ.get("PATH", "")
    found = shutil.which("git-credential-secret")
    return check("helper is found by bare name on PATH",
                 found is not None and pathlib.Path(found).parent.samefile(bin_dir))


def secret_alone() -> None:
    pw = new_password()
    code, _, err = git_credential("approve", ["secret"], request(USER, pw))
    check("secret: approve (store)", code == 0, err)
    check("secret: fill returns the stored password", fill(["secret"]) == pw)
    check("secret: fill without a username returns the only account for the host", fill(["secret"], None) == pw)
    pw_other = new_password()
    git_credential("approve", ["secret"], request(USER2, pw_other))
    check("secret: two accounts coexist on one host",
          fill(["secret"]) == pw and fill(["secret"], USER2) == pw_other)
    check("secret: fill without a username finds nothing when two accounts exist (git will ask)",
          fill(["secret"], None) is None)
    git_credential("reject", ["secret"], request(USER2))
    check("secret: stored under user@host", any(t.endswith(f"{USER}@{HOST}") for t in stored_targets()),
          str(stored_targets()))
    pw2 = new_password()
    git_credential("approve", ["secret"], request(USER, pw2))
    check("secret: approve again replaces the password", fill(["secret"]) == pw2)
    code, _, err = git_credential("reject", ["secret"], request(USER))
    check("secret: reject", code == 0, err)
    check("secret: fill after reject finds nothing", fill(["secret"]) is None)
    check("secret: nothing left in Credential Manager", stored_targets() == [], str(stored_targets()))


def with_gcm() -> None:
    code, out, err = run(["git", "credential-manager", "--version"])
    if code != 0:
        record("SKIP", "Git Credential Manager is not installed", err)
        return
    print(f"      (Git Credential Manager {out.strip().split('+')[0]})")

    ours, theirs = new_password(), new_password()
    git_credential("approve", ["manager"], request(USER, theirs))  # git ignores a helper failure here; fill checks it
    check("gcm: fill returns its password", fill(["manager"]) == theirs)
    gcm_targets = stored_targets()
    check("gcm: stored under its own git: target", any("git:" in t for t in gcm_targets), str(gcm_targets))

    check("both: secret approve alongside gcm", git_credential("approve", ["secret"], request(USER, ours))[0] == 0)
    targets = stored_targets()
    check("both: two separate Credential Manager entries", len(targets) == 2 and len(set(targets)) == 2, str(targets))
    check("both: secret fill still returns its own password", fill(["secret"]) == ours)
    check("both: gcm fill still returns its own password", fill(["manager"]) == theirs)
    check("both: the first helper in the chain wins (secret, manager)", fill(["secret", "manager"]) == ours)
    check("both: the first helper in the chain wins (manager, secret)", fill(["manager", "secret"]) == theirs)

    git_credential("reject", ["secret"], request(USER))
    check("reject via secret leaves gcm's entry alone", fill(["manager"]) == theirs and fill(["secret"]) is None)
    git_credential("approve", ["secret"], request(USER, ours))
    git_credential("reject", ["manager"], request(USER))
    check("reject via gcm leaves secret's entry alone", fill(["secret"]) == ours and fill(["manager"]) is None)
    git_credential("reject", ["secret"], request(USER))
    check("nothing left in Credential Manager", stored_targets() == [], str(stored_targets()))


def main() -> int:
    if sys.platform != "win32":
        print("SKIP  this test is for Windows only")
        return 0
    atexit.register(cleanup)
    for tool in ("git", "go"):
        if not shutil.which(tool):
            print(f"FAIL  {tool} is not on PATH")
            return 1
    print(f"git-credential-secret next to Git Credential Manager: host {HOST}\n")
    if build():
        secret_alone()
        with_gcm()
    failed = sum(1 for status, _ in results if status == "FAIL")
    counts = {s: sum(1 for status, _ in results if status == s) for s in ("PASS", "FAIL", "SKIP")}
    print(f"\nSummary: {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['SKIP']} SKIP")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

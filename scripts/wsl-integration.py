#!/usr/bin/env python3
"""Integration test for the WSL2 trampoline, against the REAL Windows Credential
Manager. Run it with Windows Python, on a machine with a WSL2 distribution:

    python -I scripts/wsl-integration.py [--distro NAME]

It builds secret, git-credential-secret and docker-credential-secret twice from
this checkout (Windows and Linux), puts the Windows ones first on PATH for this
run only, runs the Linux ones inside WSL, and checks that every command ends up
in the Windows Credential Manager. The git checks inside WSL need git there.

It uses throwaway secret-itest-<random> names with random fake passwords and
removes what it created. Output holds no secret. Exit status is 1 if a check
failed.
"""

import argparse
import atexit
import json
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
BINARIES = {
    "secret": ".",
    "git-credential-secret": "./cmd/git-credential-secret",
    "docker-credential-secret": "./cmd/docker-credential-secret",
}
failures: list[str] = []
passwords: list[str] = []
tmp = pathlib.Path(tempfile.mkdtemp(prefix=TAG + "-"))
wsl_command: list[str] = ["wsl.exe"]


def redact(text: str) -> str:
    for value in passwords:
        text = text.replace(value, "<redacted>")
    return text.strip()


def check(name: str, ok: bool, detail: str = "") -> bool:
    if not ok:
        failures.append(name)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f": {redact(detail)}" if detail and not ok else ""), flush=True)
    return ok


def new_password() -> str:
    value = "p" + secrets.token_urlsafe(18)
    passwords.append(value)
    return value


def run(args: list[str], stdin: str = "", env: dict[str, str] | None = None,
        timeout: int = 120) -> tuple[int, str, str]:
    try:
        # Bytes, not text mode: on Windows text mode would send CRLF into WSL.
        proc = subprocess.run(args, input=stdin.encode(), capture_output=True, timeout=timeout,
                              env={**os.environ, **(env or {})})
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"
    out, err = (b.decode("utf-8", "replace").replace("\r\n", "\n") for b in (proc.stdout, proc.stderr))
    return proc.returncode, out, err


def in_wsl(args: list[str], stdin: str = "") -> tuple[int, str, str]:
    return run([*wsl_command, "--exec", *args], stdin)


def wsl_path(path: pathlib.Path) -> str:
    code, out, err = in_wsl(["wslpath", "-u", str(path)])
    if code != 0:
        sys.exit(f"wslpath failed: {err.strip()}")
    return out.strip()


def build() -> bool:
    for goos, suffix in (("windows", ".exe"), ("linux", "")):
        for name, package in BINARIES.items():
            code, _, err = run(["go", "build", "-C", str(ROOT), "-o", str(tmp / goos / (name + suffix)), package],
                               env={"GOOS": goos, "GOARCH": "amd64", "CGO_ENABLED": "0"}, timeout=900)
            if not check(f"build {name} for {goos}", code == 0, err):
                return False
    # WSL appends the Windows PATH of the process that starts it.
    os.environ["PATH"] = str(tmp / "windows") + os.pathsep + os.environ.get("PATH", "")
    return True


def secret_cli(linux: str) -> None:
    windows = str(tmp / "windows" / "secret.exe")
    from_wsl, from_windows = TAG + "-from-wsl", TAG + "-from-windows"

    pw = new_password()
    code, _, err = in_wsl([linux, "set", from_wsl, USER, pw])
    if not check("secret: set from WSL", code == 0, err):
        return
    check("secret: stored in the Windows Credential Manager", run([windows, "password", from_wsl])[1] == pw)
    check("secret: password read back from WSL", in_wsl([linux, "password", from_wsl])[1] == pw)
    check("secret: login read back from WSL", in_wsl([linux, "login", from_wsl])[1] == USER)

    pw = new_password()
    run([windows, "set", from_windows, USER, pw])
    check("secret: WSL reads a credential stored on Windows", in_wsl([linux, "password", from_windows])[1] == pw)
    check("secret: list from WSL shows both", {from_wsl, from_windows} <= set(in_wsl([linux, "list"])[1].split()))

    for service in (from_wsl, from_windows):
        check(f"secret: delete {service} from WSL", in_wsl([linux, "delete", service])[0] == 0)
    check("secret: deleted on Windows", run([windows, "password", from_wsl])[0] != 0)
    check("secret: the Windows exit status reaches WSL", in_wsl([linux, "password", from_wsl])[0] == 1)


def git_helper(linux: str) -> None:
    pw = new_password()
    request = f"protocol=https\nhost={HOST}\nusername={USER}\n"
    answer = f"password={pw}"

    def git(action: str, stdin: str) -> tuple[int, str, str]:
        return in_wsl(["env", "GIT_TERMINAL_PROMPT=0", "git", "-c", "credential.helper=",
                       "-c", f"credential.helper={linux}", "credential", action], stdin)

    code, _, err = git("approve", request + answer + "\n\n")
    check("git: approve from WSL", code == 0, err)
    code, out, err = git("fill", request + "\n")
    check("git: fill from WSL returns the password", answer in out.splitlines(), err)
    windows = str(tmp / "windows" / "git-credential-secret.exe")
    check("git: stored in the Windows Credential Manager",
          answer in run([windows, "get"], request + "\n")[1].splitlines())
    git("reject", request + "\n")
    check("git: reject from WSL removes it", answer not in run([windows, "get"], request + "\n")[1].splitlines())


def docker_helper(linux: str) -> None:
    pw = new_password()
    server = f"https://{HOST}"
    windows = str(tmp / "windows" / "docker-credential-secret.exe")

    def stored(helper_run) -> bool:
        code, out, _ = helper_run("get", server)
        return code == 0 and json.loads(out).get("Secret") == pw

    def linux_run(action: str, stdin: str) -> tuple[int, str, str]:
        return in_wsl([linux, action], stdin)

    def windows_run(action: str, stdin: str) -> tuple[int, str, str]:
        return run([windows, action], stdin)

    code, out, err = linux_run("store", json.dumps({"ServerURL": server, "Username": USER, "Secret": pw}))
    check("docker: store from WSL", code == 0, out + err)
    check("docker: get from WSL", stored(linux_run))
    check("docker: stored in the Windows Credential Manager", stored(windows_run))
    check("docker: erase from WSL", linux_run("erase", server)[0] == 0)
    check("docker: erased on Windows", windows_run("get", server)[0] != 0)


def missing_windows_binary(linux: str) -> None:
    code, _, err = in_wsl(["env", "PATH=/usr/bin:/bin", linux, "list"])
    check("without secret.exe on PATH: fails and says so", code == 1 and "secret.exe not found" in err, err)


def cleanup() -> None:
    secret = tmp / "windows" / "secret.exe"
    if secret.exists():
        for service in run([str(secret), "list"])[1].splitlines():
            if TAG in service:
                run([str(secret), "delete", service])
    shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--distro", help="WSL distribution (default: the default one)")
    args = parser.parse_args()
    if sys.platform != "win32":
        print("SKIP  run this with Windows Python")
        return 0
    atexit.register(cleanup)
    for tool in ("go", "wsl.exe"):
        if not shutil.which(tool):
            print(f"FAIL  {tool} is not on PATH")
            return 1
    if args.distro:
        wsl_command.extend(["--distribution", args.distro])
    code, release, err = in_wsl(["cat", "/proc/sys/kernel/osrelease"])
    if not check("the distribution runs under WSL2", code == 0 and "wsl2" in release.lower(), release + err):
        return 1
    if build():
        linux = {name: wsl_path(tmp / "linux" / name) for name in BINARIES}
        secret_cli(linux["secret"])
        git_helper(linux["git-credential-secret"])
        docker_helper(linux["docker-credential-secret"])
        missing_windows_binary(linux["secret"])
    print(f"\n{len(failures)} check(s) failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

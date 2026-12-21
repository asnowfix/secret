#!/usr/bin/env python3
"""Integration test for docker-credential-secret against the REAL secret store.

Usage: python3 -I scripts/docker-credential-integration.py [--yes] [--skip-docker]

It builds the helper from this checkout into a temporary directory, puts that
first on PATH for this run only, and works on throwaway entries named
secret-itest-<random>, which it removes again. It never reads or writes your
~/.docker/config.json and never locks a keychain. The output holds no secrets
and names no other entry, so it can be pasted into a pull request.

One caveat: the helper's `list` reads every entry Docker stored through it, so
running this reads (and discards) any real ones you have.

Needs git, go and, for the Docker checks, docker with a running daemon.
"""

import argparse
import atexit
import base64
import json
import os
import pathlib
import platform
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
HELPER = "docker-credential-secret"  # run by bare name, as Docker does
PREFIX = "docker-credential::"
NOT_FOUND = "credentials not found in native keychain"
EXE = ".exe" if os.name == "nt" else ""
REGISTRY_IMAGE = "registry:2"
HTPASSWD_IMAGE = "httpd:2"
WINDOWS_LIMIT = 1280

results: list[tuple[str, str]] = []
sensitive: list[str] = []


def redact(text: str) -> str:
    """Masks test secrets, and any 8-character piece of one: tools echo
    fragments, as a flag parser does with an argument starting with "-"."""
    hidden = bytearray(len(text))
    for value in sensitive:
        for form in {value, json.dumps(value)[1:-1]}:
            size = min(len(form), 8)
            for piece in {form[i:i + size] for i in range(len(form) - size + 1)}:
                at = text.find(piece)
                while at >= 0:
                    hidden[at:at + size] = b"\1" * size
                    at = text.find(piece, at + 1)
    out = []
    for i, char in enumerate(text):
        if not hidden[i]:
            out.append(char)
        elif i == 0 or not hidden[i - 1]:
            out.append("<redacted>")
    return "".join(out).strip()


def record(status: str, name: str, detail: str = "") -> None:
    results.append((status, name))
    print(f"{status}  {name}" + (f": {redact(detail)}" if detail else ""), flush=True)


def check(name: str, ok: bool, detail: str = "") -> bool:
    record("PASS" if ok else "FAIL", name, "" if ok else detail)
    return ok


def new_secret(extra: str = "") -> str:
    # The fixed first letter keeps a secret from ever looking like a flag.
    value = "s" + secrets.token_urlsafe(18) + extra
    sensitive.append(value)
    return value


def run(args: list[str], stdin: str = "", env: dict[str, str] | None = None,
        show_stderr: bool = False, timeout: int = 300) -> tuple[int, str, str]:
    """Returns (exit code, stdout, stderr). show_stderr also prints the child's
    stderr, redacted. If ours is a terminal the child gets a pseudo-terminal
    there, which keeps the long, interactive time limit for macOS keychain
    prompts."""
    reader_fd = writer_fd = None
    if show_stderr and os.name != "nt" and sys.stderr.isatty():
        reader_fd, writer_fd = os.openpty()
    chunks: list[bytes] = []

    def drain() -> None:
        try:
            while chunk := os.read(reader_fd, 4096):
                chunks.append(chunk)
        except OSError:  # Linux reports the closed terminal this way
            pass

    try:
        proc = subprocess.Popen(
            args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if writer_fd is None else writer_fd,
            encoding="utf-8", errors="replace",
        )
    finally:
        if writer_fd is not None:
            os.close(writer_fd)
    reader = None
    if reader_fd is not None:
        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
    try:
        out, err = proc.communicate(stdin, timeout=timeout)
        code = proc.returncode
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        code, out, err = 124, "", f"timed out after {timeout}s"
    if reader is not None:
        reader.join(5)
        if not reader.is_alive():
            os.close(reader_fd)
        err = (err or "") + b"".join(chunks).decode("utf-8", "replace")
    err = err or ""
    if show_stderr and err.strip():
        print(redact(err), file=sys.stderr, flush=True)
    return code, out, err


def helper(action: str, stdin: str = "") -> tuple[int, str]:
    code, out, _ = run([HELPER, action], stdin, show_stderr=True)
    return code, out


def store(url: str, user: str, secret: str) -> tuple[int, str]:
    return helper("store", json.dumps({"ServerURL": url, "Username": user, "Secret": secret}))


def get_matches(url: str, user: str, secret: str) -> tuple[bool, str]:
    code, out = helper("get", url)
    if code != 0:
        return False, f"exit {code}: {out}"
    try:
        got = json.loads(out)
    except ValueError:
        return False, "output is not JSON"
    wrong = [k for k, v in (("ServerURL", url), ("Username", user), ("Secret", secret)) if got.get(k) != v]
    return not wrong, f"wrong field(s): {', '.join(wrong)}"


def list_entries() -> dict[str, str] | None:
    # stderr is captured because warnings name other entries.
    code, out, _ = run([HELPER, "list"], "unused")
    if code != 0:
        return None
    try:
        entries = json.loads(out)
    except ValueError:
        return None
    return entries if isinstance(entries, dict) else None


class Session:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.tag = "secret-itest-" + secrets.token_hex(4)
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix=self.tag + "-"))
        self.urls: set[str] = set()
        self.plain: str | None = None
        self.container: str | None = None
        self.image: str | None = None
        self.docker: str | None = None
        self.docker_env: dict[str, str] = {}
        self.cleaned = False

    def pause(self, what: str) -> None:
        print(f"\n>>> About to {what}.", flush=True)
        if sys.platform == "darwin":
            print('>>> If macOS shows a keychain dialog, click "Always Allow" (or "Allow").\n'
                  ">>> If it asks to unlock a locked keychain, unlock it, or click Cancel to stop that check.")
        elif sys.platform.startswith("linux"):
            print(">>> If your keyring asks to unlock, enter your password, or cancel to stop that check.")
        if not self.args.yes:
            input(">>> Press Enter to continue (Ctrl-C to abort and clean up) ")

    def build(self) -> bool:
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        for name, package in ((HELPER, "./cmd/docker-credential-secret"), ("secret", ".")):
            code, _, err = run(["go", "build", "-C", str(ROOT), "-o", str(bin_dir / (name + EXE)), package],
                               timeout=900)
            if not check(f"build {name}", code == 0, err):
                return False
        os.environ["PATH"] = str(bin_dir) + os.pathsep + os.environ.get("PATH", "")
        os.environ.pop("SECRET_BACKEND", None)  # test the platform default
        self.secret_cli = str(bin_dir / ("secret" + EXE))
        found = shutil.which(HELPER)
        return check("helper is found by bare name on PATH",
                     found is not None and pathlib.Path(found).parent.samefile(bin_dir))

    def new_url(self, url: str) -> str:
        self.urls.add(url)  # registered before storing, so cleanup covers it
        return url

    def protocol(self) -> None:
        code, out = helper("version")
        check("version", code == 0 and out.startswith(HELPER + " ("), f"exit {code}: {out}")

        hub = self.new_url(f"https://{self.tag}.invalid/v1/")
        other = self.new_url(f"{self.tag}.invalid:5000")
        self.pause(f"create, read, list and delete test entries for {self.tag}.invalid")

        for action in ("get", "erase"):
            code, out = helper(action, hub)
            check(f"{action} of a missing entry: exit 1 and the not-found text",
                  code == 1 and out.strip() == NOT_FOUND, f"exit {code}: {out}")

        first = new_secret(""" "q' $x \\y""")
        code, out = store(hub, "itest-user", first)
        check("store", code == 0 and out == "", f"exit {code}: {out}")
        check("get returns what was stored", *get_matches(hub, "itest-user", first))

        second = new_secret()
        code, out = store(hub, "itest-user2", second)
        check("second store of the same server succeeds (upsert)", code == 0, f"exit {code}: {out}")
        check("get returns the replacement", *get_matches(hub, "itest-user2", second))

        token = new_secret()
        code, out = store(other, "<token>", token)
        check("store an identity token under host:port", code == 0, f"exit {code}: {out}")
        check("get the identity token back verbatim", *get_matches(other, "<token>", token))

        self.plain = self.tag + "-plain"
        code, _, _ = run([self.secret_cli, "set", "--", self.plain, "itest-plain", new_secret()], show_stderr=True)
        have_plain = check("create a non-Docker entry with `secret set`", code == 0, f"exit {code}")

        self.pause("list credentials; this also reads any real Docker entries, without printing them")
        entries = list_entries()
        if check("list succeeds", entries is not None):
            mine = {k: v for k, v in entries.items() if self.tag in k}
            check("list maps the test servers to their usernames",
                  mine.get(hub) == "itest-user2" and mine.get(other) == "<token>",
                  f"{len(mine)} test entries returned, wrong or missing")
            if have_plain:
                check("list omits non-Docker entries and strips the key prefix",
                      set(mine) <= {hub, other} and not any(k.startswith(PREFIX) for k in entries),
                      "a non-Docker or prefixed test entry was listed")

        code, out, _ = run([self.secret_cli, "password", "--", PREFIX + hub], show_stderr=True)
        check("`secret password` reads the helper's entry (cross-binary)",
              code == 0 and out.rstrip("\r\n") == second, f"exit {code}, value differs or unreadable")

        unicode_secret = new_secret("é€")
        code, out = store(hub, "itest-user", unicode_secret)
        check("store a non-ASCII secret", code == 0, f"exit {code}: {out}")
        check("non-ASCII secret round-trips", *get_matches(hub, "itest-user", unicode_secret))

        if sys.platform == "win32":
            fits = "a" * WINDOWS_LIMIT
            code, out = store(hub, "itest-user", fits)
            check(f"store {WINDOWS_LIMIT} characters (Windows limit)", code == 0, f"exit {code}: {out}")
            check("secret at the limit round-trips", *get_matches(hub, "itest-user", fits))
            code, out = store(hub, "itest-user", fits + "a")
            check("one character over the limit is refused with a clear error",
                  code == 1 and "too long" in out, f"exit {code}: {out}")
            check("the previous secret survives the refused store", *get_matches(hub, "itest-user", fits))
        else:
            long = new_secret("x" * 3000)
            code, out = store(hub, "itest-user", long)
            check("store a 3000-character secret", code == 0, f"exit {code}: {out}")
            check("long secret round-trips", *get_matches(hub, "itest-user", long))

        for url in (hub, other):
            code, out = helper("erase", url)
            check(f"erase {'the URL' if url == hub else 'the host:port'} entry", code == 0 and out == "",
                  f"exit {code}: {out}")
            code, out = helper("get", url)
            check("get after erase is not found", code == 1 and out.strip() == NOT_FOUND, f"exit {code}: {out}")
        entries = list_entries()
        check("list omits erased entries", entries is not None and hub not in entries and other not in entries)

    def docker_setup(self) -> str | None:
        """Returns why the Docker checks cannot run, or None."""
        self.docker = shutil.which("docker")
        if not self.docker:
            return "docker not found on PATH"
        # A temporary DOCKER_CONFIG hides the CLI's contexts, so the daemon has
        # to be named. Asking `docker context` would read the real config.json.
        env = {k: v for k, v in os.environ.items()
               if k not in ("DOCKER_CONTEXT", "DOCKER_AUTH_CONFIG")}
        host = self.args.docker_host or env.get("DOCKER_HOST")
        if not host and os.name != "nt":
            for sock in ("~/.orbstack/run/docker.sock", "~/.docker/run/docker.sock", "/var/run/docker.sock"):
                path = pathlib.Path(os.path.expanduser(sock))
                if path.is_socket():
                    host = "unix://" + str(path)
                    break
        if host:
            env["DOCKER_HOST"] = host
        # For infrastructure commands: a non-empty "auths" stops the CLI from
        # picking a default credential store and reading your Docker Hub login.
        plain = self.tmp / "docker-plain"
        plain.mkdir()
        (plain / "config.json").write_text(json.dumps({"auths": {"unused.invalid": {}}}), encoding="utf-8")
        self.plain_env = env | {"DOCKER_CONFIG": str(plain)}
        creds = self.tmp / "docker-creds"
        creds.mkdir()
        self.config = creds / "config.json"
        self.config.write_text(json.dumps({"credsStore": "secret"}), encoding="utf-8")
        self.docker_env = env | {"DOCKER_CONFIG": str(creds), "DOCKER_BUILDKIT": "0"}

        code, _, err = self.infra("version", "--format", "{{.Server.Version}}")
        if code != 0:
            return "no reachable Docker daemon (start it, or pass --docker-host): " + err
        for image in (REGISTRY_IMAGE, HTPASSWD_IMAGE):
            if self.infra("image", "inspect", image)[0] != 0:
                code, _, err = self.infra("pull", image)
                if code != 0:
                    return f"cannot pull {image}: {err}"
        return None

    def infra(self, *args: str, stdin: str = "") -> tuple[int, str, str]:
        return run([self.docker, *args], stdin, env=self.plain_env, timeout=600)

    def client(self, *args: str, stdin: str = "") -> tuple[int, str]:
        code, out, err = run([self.docker, *args], stdin, env=self.docker_env, timeout=600)
        return code, out + err

    def start_registry(self, user: str, password: str) -> str | None:
        """Returns localhost:<port> of a password-protected registry."""
        code, line, _ = self.infra("run", "--rm", "-i", "--pull", "never", "--entrypoint", "htpasswd",
                                   HTPASSWD_IMAGE, "-Bni", user, stdin=password + "\n")
        if code != 0:
            return None
        htpasswd = self.tmp / "htpasswd"
        htpasswd.write_text(line.strip() + "\n", encoding="utf-8", newline="\n")
        self.container = self.tag
        # Publish a port chosen here, not "-p 127.0.0.1::5000": on Docker
        # Desktop (Windows, WSL 2) the daemon cannot log in to a registry on an
        # auto-assigned port (its HTTPS attempt hangs, so the plain-HTTP
        # fallback for localhost is never reached), but does on a fixed one.
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            wanted = probe.getsockname()[1]
        steps = (
            ("create", "--pull", "never", "--name", self.container, "-p", f"127.0.0.1:{wanted}:5000",
             "-e", "REGISTRY_AUTH=htpasswd", "-e", "REGISTRY_AUTH_HTPASSWD_REALM=itest",
             "-e", "REGISTRY_AUTH_HTPASSWD_PATH=/htpasswd", REGISTRY_IMAGE),
            ("cp", str(htpasswd), self.container + ":/htpasswd"),
            ("start", self.container),
        )
        for step in steps:
            if self.infra(*step)[0] != 0:
                return None
        code, out, _ = self.infra("port", self.container, "5000/tcp")
        if code != 0:
            return None
        port = out.split()[0].rsplit(":", 1)[1]
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/v2/", timeout=2)
            except urllib.error.HTTPError as e:
                if e.code == 401:
                    return "localhost:" + port
            except OSError:
                pass
            time.sleep(0.2)
        return None

    def config_is_clean(self, password: str, user: str) -> tuple[bool, str]:
        text = self.config.read_text(encoding="utf-8")
        basic = base64.b64encode(f"{user}:{password}".encode()).decode()
        sensitive.append(basic)
        if password in text or basic in text:
            return False, "config.json contains the secret"
        for entry in json.loads(text).get("auths", {}).values():
            if any(entry.get(k) for k in ("auth", "password", "identitytoken")):
                return False, "config.json auths entry holds a credential"
        return True, ""

    def docker_checks(self) -> None:
        reason = "--skip-docker" if self.args.skip_docker else self.docker_setup()
        if reason:
            record("SKIP", "Docker end to end", reason)
            return
        user, password = "itest-user", new_secret()
        server = self.start_registry(user, password)
        if server is None:
            record("SKIP", "Docker end to end", "could not start the local test registry")
            return
        self.new_url(server)
        self.pause(f"run docker login, build and logout against the test registry {server}")
        login = ("login", server, "-u", user, "--password-stdin")

        code, out = self.client(*login, stdin=password)
        if not check("docker login", code == 0, out):
            return
        check("config.json holds no secret after login", *self.config_is_clean(password, user))
        check("the helper has the login", *get_matches(server, user, password))
        code, out = self.client(*login, stdin=password)
        check("second docker login", code == 0, out)

        # A classic build sends every listed credential to the daemon.
        entries = list_entries()
        if entries is None:
            record("FAIL", "list before docker build")
        elif set(entries) != {server}:
            record("SKIP", "docker build", "you have other Docker entries, which a build would send to the daemon")
        else:
            context = self.tmp / "context"
            context.mkdir()
            (context / "Dockerfile").write_text("FROM scratch\nCOPY Dockerfile /\n", encoding="utf-8")
            self.image = self.tag + ":latest"
            code, out = self.client("build", "-q", "-t", self.image, str(context))
            check("docker build FROM scratch (classic builder)", code == 0, out)

        code, out = self.client("logout", server)
        check("docker logout", code == 0 and "could not erase" not in out, out)
        code, out = helper("get", server)
        check("logout removed the entry", code == 1 and out.strip() == NOT_FOUND, f"exit {code}: {out}")
        check("config.json holds no secret after logout", *self.config_is_clean(password, user))

    def cleanup(self) -> None:
        if self.cleaned:
            return
        self.cleaned = True
        print("\nCleaning up.", flush=True)
        left = []
        if shutil.which(HELPER):
            for url in sorted(self.urls):
                helper("erase", url)
                code, out = helper("get", url)
                if not (code == 1 and out.strip() == NOT_FOUND):
                    left.append(PREFIX + url)
        if self.plain:
            # Output is captured: "did not find" is the expected answer when
            # the entry is already gone or was never created.
            run([self.secret_cli, "delete", "--", self.plain])
            if run([self.secret_cli, "login", "--", self.plain])[0] == 0:
                left.append(self.plain)
        if self.container and self.infra("rm", "-f", "-v", self.container)[0] != 0:
            record("FAIL", "cleanup", f"remove the container by hand: docker rm -f -v {self.container}")
        if self.image and self.infra("image", "inspect", self.image)[0] == 0:
            self.infra("rmi", self.image)
        if self.urls or self.plain:
            check("cleanup removed every test entry", not left,
                  "could not confirm removal; delete by hand with `secret delete`: " + ", ".join(left))
        shutil.rmtree(self.tmp, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--yes", action="store_true", help="do not wait for Enter before prompting steps")
    parser.add_argument("--skip-docker", action="store_true", help="only test the helper protocol")
    parser.add_argument("--docker-host", help="daemon address, if DOCKER_HOST and the usual sockets do not work")
    args = parser.parse_args()

    if sys.version_info < (3, 12):
        sys.exit("python3 3.12 or later is required")
    if "microsoft" in platform.release().lower():
        sys.exit("On WSL the helper forwards to Windows: run this script with Windows python instead.")
    if not args.yes and not sys.stdin.isatty():
        sys.exit("stdin is not a terminal; pass --yes to run without pauses")
    for tool in ("go", "git"):
        if not shutil.which(tool):
            sys.exit(f"{tool} not found on PATH")

    revision = run(["git", "-C", str(ROOT), "describe", "--always", "--dirty"])[1].strip()
    print(f"docker-credential-secret integration test: {platform.system()} {platform.machine()}, {revision}\n")

    session = Session(args)
    atexit.register(session.cleanup)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        if session.build():
            session.protocol()
            session.docker_checks()
    except (KeyboardInterrupt, EOFError):
        record("FAIL", "run", "aborted")
    except Exception as e:  # report, then fall through to cleanup
        record("FAIL", "run", f"{type(e).__name__}: {e}")
    finally:
        session.cleanup()

    counts = {s: sum(1 for status, _ in results if status == s) for s in ("PASS", "FAIL", "SKIP")}
    print("\nSummary: " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())

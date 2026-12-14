"""kp.py - read secrets from a KeePassXC database, unlocking with Windows Hello.

The database is the single source of keys. Secret values are never printed. While
reading, the only thing written to disk is a temp file under %TEMP% that is deleted at
once (keepassxc-cli stdout is not binary-safe on Windows), except for `export`, where
the caller names the output file.

Master password: if `hello-enroll` has been run, a Windows Hello prompt (fingerprint or
face) unlocks it. If the scan fails or is cancelled, a Get-Credential window asks for the
password instead. The password is cached only inside the current process.

Configuration (environment variables):
    KP_DB          path to the .kdbx file (required)
    KP_CLI         path to keepassxc-cli.exe (default: C:\\Program Files\\KeePassXC\\keepassxc-cli.exe)
    KP_NO_HELLO=1  skip Windows Hello for this process and ask for the password

In code:
    sys.path.insert(0, "<folder holding kp.py>")
    import kp
    text = kp.get_text("Keys/api-keys.txt")                       # whole attachment as text
    tok  = kp.get_labeled("Keys/api-keys.txt", "Cloudflare token")  # the line "label: value"

From a shell (no secret is shown):
    python kp.py ls                    # list entries
    python kp.py export ENTRY OUTFILE  # write an attachment to a file (delete it when done)
    python kp.py hello-enroll          # type the master password once, then bind it to Windows Hello
    python kp.py hello-status          # enrolled or not
    python kp.py hello-remove          # delete the Hello key and the encrypted file
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

KP = os.environ.get("KP_CLI", r"C:\Program Files\KeePassXC\keepassxc-cli.exe")
DB = os.environ.get("KP_DB", "")

sys.path.insert(0, str(Path(__file__).parent))

_pw = None              # master password, cached for this process only
_pw_from_hello = False
_hello_failed = False   # Hello already failed in this process: do not ask again


def _db() -> str:
    if not DB or not Path(DB).exists():
        raise RuntimeError("Set KP_DB to the path of your .kdbx file")
    return DB


def _hello_unlock():
    """Master password from Windows Hello, or None if not enrolled, cancelled or failed."""
    global _hello_failed
    if _hello_failed or os.environ.get("KP_NO_HELLO") == "1":
        return None
    try:
        import kp_hello
        if not kp_hello.enrolled_file_exists():
            return None
        return kp_hello.unlock()
    except Exception as e:  # cancelled, pywinrt missing, damaged file: fall back to typing
        _hello_failed = True
        print(f"[kp] Windows Hello unlock failed ({e}); asking for the master password", file=sys.stderr)
        return None


def _master() -> str:
    """Master password, once per process: Windows Hello first, then a Get-Credential window."""
    global _pw, _pw_from_hello
    if _pw is None:
        pw = _hello_unlock()
        if pw:
            _pw, _pw_from_hello = pw, True
            return _pw
        name = Path(DB).name.replace("'", "")
        ps = ("$c = Get-Credential -UserName 'KeePass-master' "
              f"-Message '{name} - master password'; "
              "if ($c) { [Console]::Out.Write($c.GetNetworkCredential().Password) }")
        r = subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps], capture_output=True)
        pw = r.stdout.decode("utf-8", "strict")
        if not pw:
            raise RuntimeError("Master password entry was cancelled")
        _pw, _pw_from_hello = pw, False
    return _pw


def _cli(args: list) -> subprocess.CompletedProcess:
    global _pw, _hello_failed
    r = subprocess.run([KP] + args, input=(_master() + "\n").encode("utf-8"), capture_output=True)
    if r.returncode != 0:
        err = r.stderr.decode("utf-8", "replace").strip().splitlines()
        if any("credential" in e.lower() or "invalid" in e.lower() for e in err):
            if _pw_from_hello:
                # The stored password no longer opens the database (it was probably changed).
                _hello_failed = True
                print("[kp] The password from Windows Hello did not open the database. "
                      "If you changed the master password, run: kp.py hello-enroll", file=sys.stderr)
            _pw = None  # wrong password: ask again next time
        raise RuntimeError(f"keepassxc-cli {args[0]} failed (exit {r.returncode}): {err[-1] if err else ''}")
    return r


def get_bytes(entry: str, attachment: str = None) -> bytes:
    """An entry's attachment as bytes (attachment name defaults to the entry's last path part)."""
    name = attachment or entry.rsplit("/", 1)[-1]
    # Do not use --stdout: on Windows keepassxc-cli writes stdout in text mode and corrupts
    # binary data. Export to a temp file, read it into memory and delete it at once.
    d = tempfile.mkdtemp(prefix="kp_")
    try:
        f = os.path.join(d, "a.bin")
        _cli(["attachment-export", "-q", _db(), entry, name, f])
        with open(f, "rb") as fh:
            return fh.read()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def get_text(entry: str, attachment: str = None) -> str:
    return get_bytes(entry, attachment).decode("utf-8-sig")


def get_labeled(entry: str, label: str, sep: str = ":") -> str:
    """Value after `label<sep>` on the first line whose label matches (case-insensitive)."""
    for line in get_text(entry).splitlines():
        if sep in line and line.split(sep, 1)[0].strip().lower() == label.strip().lower():
            return line.split(sep, 1)[1].strip()
    raise KeyError(f"No line '{label}' in {entry}")


def list_entries() -> list:
    out = _cli(["ls", "-q", "-R", "-f", _db()]).stdout.decode("utf-8", "replace")
    return [l.strip() for l in out.splitlines() if l.strip() and not l.strip().endswith("/")]


def _main(argv):
    if not argv or argv[0] not in ("ls", "export", "hello-enroll", "hello-status", "hello-remove"):
        print(__doc__)
        return 2
    if argv[0] == "hello-enroll":
        # Type the master password once, prove it opens the database, then bind it to Hello.
        global _hello_failed
        _hello_failed = True  # force typing; ignore any existing enrollment
        _cli(["ls", "-q", _db()])
        import kp_hello
        print("Master password OK. Creating the Windows Hello key (expect 2-3 scans)", flush=True)
        try:
            kp_hello.enroll(_master())
        except kp_hello.HelloError as e:
            print(f"Enrollment failed: {e}")
            return e.code
        print("enrolled")
        return 0
    if argv[0] in ("hello-status", "hello-remove"):
        import kp_hello
        try:
            if argv[0] == "hello-remove":
                kp_hello.remove()
                print("removed")
            else:
                print(kp_hello.status())
        except kp_hello.HelloError as e:
            print(e)
            return e.code
        return 0
    if argv[0] == "ls":
        for e in list_entries():
            print(e)
    elif argv[0] == "export":
        data = get_bytes(argv[1])
        Path(argv[2]).write_bytes(data)
        print(f"exported {argv[1]} -> {argv[2]} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))

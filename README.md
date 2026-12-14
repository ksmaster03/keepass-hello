# keepass-hello

**English** · [ภาษาไทย](README.th.md)

![A glowing fingerprint on a glass vault door with a row of brass keys behind it](docs/keepass-hello-hero.jpg)

Read API keys and other secrets from a KeePassXC database in Python scripts, and unlock the database with Windows Hello (fingerprint or face) instead of typing the master password. It was built so an AI coding agent can use keys without seeing them and without anyone pasting them into a chat. A person still has to be at the machine and scan for every process that needs a key.

## What it does

- `kp.get_text()` and `kp.get_labeled()` return a secret to the calling script. Nothing is printed.
- The master password is unlocked by a Windows Hello prompt. If the scan fails or is cancelled, a password window opens instead, so a script never gets stuck.
- The master password is stored only in encrypted form, and the file opens only on the same machine, the same Windows account and after a successful scan.
- The password is cached inside one process only. The next process asks for a scan again.
- Two dependencies: KeePassXC (for `keepassxc-cli`) and `pywinrt` for the Windows Hello API. Everything else is the Python standard library.

## Quick start

You need Windows 10 or 11 with Windows Hello set up, [KeePassXC](https://keepassxc.org/) and Python 3.

```powershell
python -m pip install winrt-runtime winrt-Windows.Security.Credentials winrt-Windows.Security.Cryptography winrt-Windows.Storage.Streams winrt-Windows.Foundation
$env:KP_DB = "C:\path\to\Keys.kdbx"
python kp.py hello-enroll   # type the master password once, then scan 2-3 times
python kp.py hello-status   # prints: enrolled
python kp.py ls             # one scan, then the entry list
```

Store each set of keys as a text attachment on an entry, one `label: value` per line, then read it from a script:

```python
import sys
sys.path.insert(0, r"C:\path\to\keepass-hello")
import kp

token = kp.get_labeled("Keys/api-keys.txt", "Cloudflare token")
```

## Commands and settings

| Command | What it does |
|---|---|
| `python kp.py ls` | List entries |
| `python kp.py export ENTRY OUTFILE` | Write an attachment to a file. Delete the file when you are done |
| `python kp.py hello-enroll` | Bind the master password to Windows Hello. Run it again after changing the master password |
| `python kp.py hello-status` | `enrolled`, or the reason it is not |
| `python kp.py hello-remove` | Delete the Hello key and the encrypted file. Back to typing only |

| Variable | Default | Meaning |
|---|---|---|
| `KP_DB` | none, required | Path to the `.kdbx` file |
| `KP_CLI` | `C:\Program Files\KeePassXC\keepassxc-cli.exe` | Path to `keepassxc-cli` |
| `KP_NO_HELLO` | unset | `1` skips Windows Hello for this process |
| `KP_HELLO_KEY_NAME` | `KeePassHello` | Name of the Windows Hello key |
| `KP_HELLO_CHALLENGE` | `KeePassHello-unlock-v2\|` | Challenge prefix. Changing it after enrollment means enrolling again |
| `KP_HELLO_FILE` | `%LOCALAPPDATA%\kp-hello\master.bin` | Encrypted master password file |

## How it works

**Windows Hello signs, it does not decrypt.** The Hello API (`KeyCredentialManager`) gives an app an RSA key kept in the TPM that signs only after a successful scan. There is no decrypt call. At enrollment `kp_hello.py` picks a random salt and has Hello sign a fixed challenge plus that salt. RSA PKCS#1 v1.5 signatures are deterministic, so the same challenge gives the same signature every time. Enrollment signs twice and refuses to continue if the two signatures differ.

**The signature becomes the key.** HMAC-SHA256 derives an encryption key and a MAC key from the signature. The master password is encrypted with HMAC-SHA256 in counter mode, then sealed with an HMAC tag (encrypt-then-MAC). Everything uses the standard library.

**DPAPI wraps the file.** The whole blob is wrapped with DPAPI for the current Windows user, so copying `master.bin` to another machine or account gives nothing.

**Attachments go through a temp file.** On Windows `keepassxc-cli --stdout` writes in text mode and corrupts binary data, so each attachment is exported to a temp folder under `%TEMP%`, read into memory and the folder is deleted at once.

## Known limitations

- Windows only. Windows Hello and DPAPI are Windows APIs.
- Every new process asks for a scan. A script that starts many processes asks many times.
- If the master password changes, the stored file stops working. `kp.py` notices, falls back to the password window and tells you to run `hello-enroll` again.
- While a script runs, the master password and the secret it read are in that process's memory.
- There are no automated tests. It was checked by hand on one Windows 11 laptop with a fingerprint reader.

## License

[MIT](LICENSE)

"""The keys that tests use for the admin interface."""
import base64
import hashlib
import hmac
import os
import subprocess

# In the examples in crates/config: nobody has the private key.
EXAMPLE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD me@laptop"


def expand(secret, purpose, attempt=0):
    """HKDF-Expand (RFC 5869) with SHA-256, 64 bytes."""
    out = last = b""
    for n in (1, 2):
        last = hmac.digest(secret, last + purpose + bytes([attempt, n]), "sha256")
        out += last
    return out


def openssl(*args, given=None):
    return subprocess.run(["openssl", *args], input=given, check=True, capture_output=True).stdout


def fingerprint(public):
    return "sha256//" + base64.b64encode(hashlib.sha256(public).digest()).decode()


def pins(secret):
    """What a router with this secret, in base64, says on its console: the fingerprints of its
    hybrid key and of that for curl. They do not come from our code, but from OpenSSL."""
    secret = base64.b64decode(secret)
    seeds = expand(secret, b"omnia host key: ML-DSA-44 and Ed25519")
    # The bytes of a key are at the end of each form.
    new = openssl("genpkey", "-algorithm", "ML-DSA-44", "-pkeyopt", f"hexseed:{seeds[:32].hex()}", "-outform", "DER", "-outpubkey", "/dev/stdout", "-out", "/dev/null")[-1312:]
    old = openssl("pkey", "-inform", "DER", "-pubout", "-outform", "DER", given=bytes.fromhex("302e020100300506032b657004220420") + seeds[32:])[-32:]
    hybrid = bytes.fromhex("30820551300a06082b0601050507062703820541" "00") + new + old
    # All but one of some 2^190 numbers are keys: the first attempt is good.
    number = expand(secret, b"omnia host key: P-384")[:48]
    curl = openssl("ec", "-inform", "DER", "-pubout", "-outform", "DER", given=bytes.fromhex("303e0201010430") + number + bytes.fromhex("a00706052b81040022"))
    return fingerprint(hybrid), fingerprint(curl)


def pin(secret):
    """The one that omniactl wants."""
    return pins(secret)[0]


# ML-DSA-44 and Ed25519 in one key.
HYBRID = "mldsa44-ed25519"


def ssh(path, kind="ed25519", passphrase=""):
    """Makes an SSH key, unless there is one. Returns its public line."""
    if not os.path.exists(f"{path}.pub"):
        if os.path.exists(path):
            os.unlink(path)
        subprocess.run(["ssh-keygen", "-q", "-N", passphrase, "-C", "test", "-t", kind, "-f", path], check=True)
    with open(f"{path}.pub") as f:
        return f.read().strip()


def administrator(config, line):
    """The example with this key as its administrator."""
    assert EXAMPLE in config
    return config.replace(EXAMPLE, line)

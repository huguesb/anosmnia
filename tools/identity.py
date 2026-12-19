"""The keys that tests use for the admin interface."""
import base64
import hashlib
import os
import subprocess

# In the examples in crates/config: nobody has the private key.
EXAMPLE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD me@laptop"
# What comes before the 32 bytes of an Ed25519 key in PKCS#8.
PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def pin(secret):
    """What a router with this secret, in base64, says on its console. It does not come
    from our code, but from OpenSSL."""
    public = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                            input=PREFIX + base64.b64decode(secret), check=True, capture_output=True).stdout
    return "sha256//" + base64.b64encode(hashlib.sha256(public).digest()).decode()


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

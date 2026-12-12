#!/usr/bin/env python3
"""Verify a regulator pack offline (Stage 4 plan, "Keys and verifiers").

    python3 verify_pack.py --keys export-keys.json PACK.zip|DIR

Checks, as the Go verifier (cmd/pqr-verify) does:
  - the manifest's ML-DSA-65 signature, under the published key and the
    context string "pqr.example export manifest v1" (FIPS 204);
  - that the manifest is in canonical form: Go's encoding/json of the
    manifest with its files sorted by path, no duplicate and no unsafe path;
  - that every listed file is present with its SHA-256 and size;
  - that no file is present that the manifest does not list (the README
    and the signed manifest itself excepted).

Needs Python 3.9+ and the "cryptography" package with ML-DSA (version 46 or
later; tested with 50). Exit codes: 0 the pack verifies, 1 it does not,
2 usage.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import zipfile

FORMAT = "pqr-export-manifest/1"
CONTEXT = b"pqr.example export manifest v1"
ALG = "ML-DSA-65"
MANIFEST = "manifest.signed.json"
README = "README.txt"
# DER SubjectPublicKeyInfo header of an ML-DSA-65 key (id-ml-dsa-65, no
# parameters, a 1952-byte key in a BIT STRING with no unused bits).
SPKI_HEADER = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
PATH = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$")
FIELDS = ["format", "tenant", "as_of", "generated", "method", "profile", "profile_hash", "files"]
FILE_FIELDS = ["path", "sha256", "bytes"]


class Fail(Exception):
    pass


def go_string(s):
    """A string as Go's encoding/json writes it (HTML-safe escaping)."""
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20 or ch in "<>&" or o in (0x2028, 0x2029):
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def go_value(v):
    if isinstance(v, str):
        return go_string(v)
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if v is None:
        return "null"
    raise Fail("unexpected value in the manifest: %r" % (v,))


def safe_path(p):
    if not p or len(p) > 200 or not PATH.match(p):
        return False
    return all(seg not in (".", "..") and not seg.endswith(".") for seg in p.split("/"))


def canonical(m):
    """Go's json.Marshal of the manifest struct, files sorted by path."""
    if list(m.keys()) != FIELDS:
        raise Fail("the manifest's fields are not the format's, in order")
    files = m["files"] or []
    for f in files:
        if list(f.keys()) != FILE_FIELDS:
            raise Fail("a file entry's fields are not the format's, in order")
        if not safe_path(f["path"]):
            raise Fail("unsafe path %r" % f["path"])
    files = sorted(files, key=lambda f: f["path"].encode("utf-8"))
    for a, b in zip(files, files[1:]):
        if a["path"] == b["path"]:
            raise Fail("duplicate path %s" % a["path"])
    parts = []
    for k in FIELDS[:-1]:
        parts.append(go_string(k) + ":" + go_value(m[k]))
    fs = ",".join("{" + ",".join(go_string(k) + ":" + go_value(f[k]) for k in FILE_FIELDS) + "}" for f in files)
    parts.append('"files":' + ("[" + fs + "]" if m["files"] is not None else "null"))
    return ("{" + ",".join(parts) + "}").encode("utf-8")


def load_keys(path):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    keys = {}
    with open(path, "rb") as f:
        data = json.load(f)
    for k in data.get("keys", []):
        if k.get("alg") != ALG or k.get("context") != CONTEXT.decode():
            continue
        der = base64.b64decode(k["public_key"])
        if not der.startswith(SPKI_HEADER) or len(der) != len(SPKI_HEADER) + 1952:
            raise Fail("key %s is not an ML-DSA-65 public key" % k.get("key_id"))
        raw = der[len(SPKI_HEADER):]
        label = k["key_id"].split(":", 1)[0]
        if k["key_id"] != label + ":" + hashlib.sha256(raw).hexdigest()[:16]:
            raise Fail("key %s: the identifier does not match the key" % k["key_id"])
        keys[k["key_id"]] = mldsa.MLDSA65PublicKey.from_public_bytes(raw)
    if not keys:
        raise Fail("no ML-DSA-65 key for the manifest context in the keys file")
    return keys


def read_pack(path):
    files = {}
    if os.path.isdir(path):
        for root, _, names in os.walk(path):
            for n in names:
                full = os.path.join(root, n)
                rel = os.path.relpath(full, path).replace(os.sep, "/")
                with open(full, "rb") as f:
                    files[rel] = f.read()
    else:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                if info.filename in files:
                    raise Fail("%s appears twice" % info.filename)
                if info.file_size > 256 << 20:
                    raise Fail("%s is too large" % info.filename)
                files[info.filename] = z.read(info)
    signed = files.pop(MANIFEST, None)
    files.pop(README, None)
    if signed is None:
        raise Fail("no " + MANIFEST)
    return signed, files


def verify(keys, signed, files):
    from cryptography.exceptions import InvalidSignature

    s = json.loads(signed)
    raw = base64.b64decode(s["manifest"])
    m = json.loads(raw, object_pairs_hook=lambda pairs: dict(pairs))
    if m.get("format") != FORMAT:
        raise Fail("not a %s manifest" % FORMAT)
    if canonical(m) != raw:
        raise Fail("manifest is not in canonical form")
    ok = False
    for sig in s.get("signatures") or []:
        if sig.get("alg") != ALG or sig.get("key_id") not in keys:
            continue
        try:
            keys[sig["key_id"]].verify(base64.b64decode(sig["sig"]), raw, CONTEXT)
            ok = True
        except InvalidSignature:
            pass
    if not ok:
        raise Fail("no valid %s signature" % ALG)
    listed = set()
    for f in m["files"] or []:
        listed.add(f["path"])
        b = files.get(f["path"])
        if b is None or hashlib.sha256(b).hexdigest() != f["sha256"] or len(b) != f["bytes"]:
            raise Fail("file %s missing or changed" % f["path"])
    for p in files:
        if p not in listed:
            raise Fail("file %s is not in the manifest" % p)
    return m


def main(argv):
    ap = argparse.ArgumentParser(description="Verify a regulator pack offline.")
    ap.add_argument("--keys", required=True, help="the published keys file (export-keys.json)")
    ap.add_argument("pack", help="a pack bundle (.zip) or a directory it was unpacked into")
    a = ap.parse_args(argv)
    try:
        keys = load_keys(a.keys)
    except ImportError:
        print("verify_pack: the cryptography package with ML-DSA is needed (pip install 'cryptography>=46')", file=sys.stderr)
        return 2
    except (Fail, OSError, ValueError, KeyError) as e:
        print("verify_pack:", e, file=sys.stderr)
        return 2
    try:
        signed, files = read_pack(a.pack)
        m = verify(keys, signed, files)
    except (Fail, ValueError, KeyError, TypeError, zipfile.BadZipFile) as e:
        print("FAIL:", e)
        return 1
    print("OK: %d files; tenant %s; as of %s; method %s; profile %s; signed with %s"
          % (len(m["files"] or []), m["tenant"], m["as_of"][:10], m["method"], m["profile"], ALG))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

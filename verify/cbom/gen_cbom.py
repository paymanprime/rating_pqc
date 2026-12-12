"""Builds test CBOMs in our endpoint profile, for CycloneDX 1.7 and 1.6, and
validates them, and the official CycloneDX CBOM examples, against the official
schemas. Usage: python3 gen_cbom.py <cyclonedx-spec/schema dir> [<bom-examples dir>]"""
import json, sys, os, hashlib, copy
from jsonschema import Draft7Validator, Draft202012Validator
from referencing import Registry, Resource

schema_dir = sys.argv[1]
docs = {}
for f in os.listdir(schema_dir):
    if f.endswith(".schema.json"):
        d = json.load(open(os.path.join(schema_dir, f)))
        docs[f] = d
reg = Registry()
for f, d in docs.items():
    r = Resource.from_contents(d, default_specification=__import__("referencing.jsonschema").jsonschema.DRAFT7)
    reg = reg.with_resource(d.get("$id", f), r).with_resource(f, r)
def validate(bom):
    s = docs[f"bom-{bom['specVersion']}.schema.json"]
    cls = Draft7Validator if "draft-07" in s.get("$schema", "") else Draft202012Validator
    errs = sorted(cls(s, registry=reg).iter_errors(bom), key=lambda e: list(e.path))
    return [f"{list(e.path)}: {e.message[:120]}" for e in errs]

leaf = hashlib.sha256(b"leaf certificate DER").hexdigest()
inter = hashlib.sha256(b"intermediate certificate DER").hexdigest()

def alg(ref, name, prim, fam=None, param=None, curve=None):
    a = {"primitive": prim}
    if fam: a["algorithmFamily"] = fam
    if param: a["parameterSetIdentifier"] = param
    if curve: a["ellipticCurve"] = curve
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": a}}

def profile17(groups_extra=(), cert=leaf):
    comps = [
        alg("alg/mlkem768", "ML-KEM-768", "kem", "ML-KEM", "768"),
        alg("alg/x25519", "X25519", "key-agree", "ECDH", curve="other/Curve25519"),
        {"type": "cryptographic-asset", "bom-ref": "alg/hybrid", "name": "X25519MLKEM768",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "combiner"}}},
        alg("alg/mldsa65", "ML-DSA-65", "signature", "ML-DSA", "65"),
        {"type": "cryptographic-asset", "bom-ref": "cert/leaf", "name": "api.example.com",
         "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"subjectName": "CN=api.example.com",
             "fingerprint": {"alg": "SHA-256", "content": cert}}}},
        {"type": "cryptographic-asset", "bom-ref": "proto/api", "name": "TLSv1.3",
         "properties": [{"name": "pqr:endpoint", "value": "api.example.com:443"}],
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3",
             "relatedCryptographicAssets": [{"type": "algorithm", "ref": "alg/hybrid"}, {"type": "algorithm", "ref": "alg/x25519"},
                                            {"type": "certificate", "ref": "cert/leaf"}]}}},
    ]
    for g in groups_extra:
        comps.append(alg("alg/" + g, g, "kem"))
        comps[[c["bom-ref"] for c in comps].index("proto/api")]["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"].append({"type": "algorithm", "ref": "alg/" + g})
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"component": {"type": "application", "name": "Example Payroll", "version": "2026.12.1"}},
            "components": comps,
            # Neither version can link a combiner to its parts inside cryptoProperties; the dependency graph does.
            "dependencies": [{"ref": "alg/hybrid", "dependsOn": ["alg/mlkem768", "alg/x25519"]}]}

def to16(b):
    b = copy.deepcopy(b); b["specVersion"] = "1.6"
    for c in b["components"]:
        cp = c.get("cryptoProperties", {})
        ap = cp.get("algorithmProperties")
        if ap:
            ap.pop("algorithmFamily", None)
            if "ellipticCurve" in ap: ap["curve"] = ap.pop("ellipticCurve").split("/")[-1].lower()
        pp = cp.get("protocolProperties")
        if pp and "relatedCryptographicAssets" in pp:
            pp["cryptoRefArray"] = [r["ref"] for r in pp.pop("relatedCryptographicAssets")]
        cert = cp.get("certificateProperties")
        if cert and "fingerprint" in cert:
            c["hashes"] = [cert.pop("fingerprint")]
    return b

out = {"profile-1.7.json": profile17(), "profile-1.6.json": to16(profile17()),
       "claims-cnsa-1.7.json": profile17(groups_extra=["SecP384r1MLKEM1024"]),
       "wrong-cert-1.7.json": profile17(cert=hashlib.sha256(b"some other certificate").hexdigest())}
bad = 0
for name, b in out.items():
    errs = validate(b)
    print(f"{name:24s} schema {b['specVersion']}: {'valid' if not errs else errs[:3]}")
    bad += len(errs)
    json.dump(b, open(os.path.join(os.path.dirname(__file__) or ".", "testdata", name), "w"), indent=1)
json.dump({"leaf": leaf, "intermediate": inter}, open(os.path.join(os.path.dirname(__file__) or ".", "testdata", "fingerprints.json"), "w"))
if len(sys.argv) > 2:
    for root, _, files in os.walk(os.path.join(sys.argv[2], "CBOM")):
        for f in files:
            if f == "bom.json":
                b = json.load(open(os.path.join(root, f)))
                errs = validate(b)
                print(f"official {os.path.relpath(os.path.join(root, f), sys.argv[2]):42s} {b['specVersion']}: {'valid' if not errs else errs[:2]}")
sys.exit(1 if bad else 0)

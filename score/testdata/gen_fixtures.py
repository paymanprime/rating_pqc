# Builds the worked-example fixtures of the 5 December plan, Section 6.10.
import json, copy
OBS = "2026-12-10T06:00:00Z"; DOC = "2026-12-10T12:00:00Z"; ASOF = "2026-12-10T12:00:00Z"
def key(alg, param=None, bits=None, ca=False):
    k = {"alg": alg}
    if param: k["param"] = param
    if bits: k["bits"] = bits
    if ca: k["ca"] = True
    return k
p256 = [key("ecdsa","P-256"), key("ecdsa","P-256",ca=True)]
rsa2k = [key("rsa",bits=2048), key("rsa",bits=2048,ca=True)]
ssh_offer = ["mlkem768x25519-sha256","curve25519-sha256","curve25519-sha256@libssh.org",
             "ecdh-sha2-nistp256","ecdh-sha2-nistp384","ecdh-sha2-nistp521","kex-strict-s-v00@openssh.com"]
eps = [
 dict(id="api",   omega=1.0, attribution=1.0, declared=True, observed_at=OBS, edge=True,  browser_facing=True,
      kex=dict(protocol="tls", group="X25519MLKEM768"), chain=p256),
 dict(id="sftp",  omega=1.0, attribution=1.0, declared=True, observed_at=OBS,
      kex=dict(protocol="ssh", offered=ssh_offer), chain=[key("ed25519")]),
 dict(id="login", omega=0.6, attribution=1.0, declared=True, observed_at=OBS, browser_facing=True,
      kex=dict(protocol="tls", group="X25519"), chain=rsa2k),
 dict(id="portal",omega=0.3, attribution=0.9, observed_at=OBS, edge=True, browser_facing=True,
      kex=dict(protocol="tls", group="X25519MLKEM768"), chain=p256),
 dict(id="www",   omega=0.1, attribution=0.9, observed_at=OBS, edge=True, browser_facing=True,
      kex=dict(protocol="tls", group="X25519MLKEM768"), chain=p256),
 dict(id="mx",    omega=0.3, attribution=0.9, observed_at=OBS,
      kex=dict(protocol="tls", group="P-256"), chain=rsa2k),
]
# (id, v, rubric, grade, artefact); grade 0 = unanswered
items = {
 3:[("L1",1,1.0,3,"cbom-1"),("L2",1,1.0,2,"inventory"),("L4",1,0.5,1,"form"),("A1",1,1.0,2,"inventory"),("A6",1,0.5,2,"inventory")],
 4:[("L3",1,0.5,2,"agility-note"),("L5",1,1.0,2,"agility-note"),("T2",1,1.0,1,"form"),("A5",1,0.5,3,"tls-export"),("I5",1,1.0,3,"tls-export")],
 5:[("A2",1,0.5,1,"form"),("A3",1,0.0,0,""),("A4",1,0.5,1,"form"),("T1",1,1.0,2,"roadmap"),("T3",1,1.0,2,"roadmap"),("T4",1,0.5,1,"form"),
    ("T5",1,1.0,2,"roadmap"),("I1",1,1.0,2,"roadmap"),("I6",1,1.0,2,"policy"),("C1",1,1.0,2,"policy"),("C2",1,0.5,1,"form"),("C3",1,0.5,1,"form"),
    ("C4",1,0.0,0,""),("C5",1,1.0,2,"policy"),("C6",1,0.5,1,"form")],
 6:[("I2",1,1.0,3,"cbom-1"),("I3",1,0.5,2,"policy"),("I4",1,0.5,1,"form"),("VAL",1,0.0,0,""),("IND",1,0.0,0,"")],
}
def item_list(answered=True):
    out = []
    for d, lst in items.items():
        for (i, v, r, g, art) in lst:
            it = dict(id=i, dim=d, v=v, applies=True)
            if answered and g > 0:
                it.update(answered=True, rubric=r, grade=g, dated_at=DOC, artefact=art)
            out.append(it)
    for i in ("L6","L7","L8"):
        out.append(dict(id=i, dim=4, v=1, applies=False, na_reason="firmware question; pure software service"))
    return out
resp = [dict(event="chrome-p256-ca", announced="2026-12-03T00:00:00Z", enforced="2027-03-15T00:00:00Z")]
ev = [dict(id="chrome-p256-ca", date="2026-12-03T00:00:00Z", scope=["ca-key:ecdsa-p256"])]
base = dict(id="payroll-2026-12-10", as_of=ASOF, endpoints=eps, items=item_list(True), events=ev, responses=resp)
json.dump(base, open("worked.json","w"), indent=1)
oi = copy.deepcopy(base); oi["id"]="payroll-outside-in"; oi["items"]=item_list(False)
json.dump(oi, open("worked_outside_in.json","w"), indent=1)
fx = copy.deepcopy(base); fx["id"]="payroll-after-fixes"
p384 = [key("ecdsa","P-384"), key("ecdsa","P-384",ca=True)]
for e in fx["endpoints"]:
    if e["id"] in ("api","portal","www"): e["chain"]=p384; e["origin_leg"]=3
    if e["id"]=="login": e["chain"]=p384; e["kex"]["group"]="X25519MLKEM768"
json.dump(fx, open("worked_after_fixes.json","w"), indent=1)
print("fixtures written")

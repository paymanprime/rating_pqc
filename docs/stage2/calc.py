import math
def wilson(x,n,z=1.959964):
    p=x/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return c-h, c+h
for x in [990,995,999,1000]:
    lo,hi=wilson(x,1000); print(f"V1b {x}/1000: {100*lo:.2f}%..{100*hi:.2f}%")
for x in [196,198,200]:
    lo,hi=wilson(x,200); print(f"Radar {x}/200: {100*lo:.2f}%..{100*hi:.2f}%")
# Regression panel
eps, fields = 500, 6
obs = eps*fields
print("panel observations per run", obs, "0.5% =", obs*0.005)
# Connections per endpoint
p1 = 3   # P1a, P1b, P1c (P1a on a second address adds 1)
new_free = 4 + 1  # H1-H4 and the draft hybrid
print("free check per endpoint:", p1, "+", new_free, "=", p1+new_free, "; with one retry each:", 2*(p1+new_free))
n=500
for rate,label in [(50,"CDN 50/s"),(10,"shared 10/s")]:
    print(label, "500 endpoints x", p1+new_free, "=", n*(p1+new_free), "handshakes ->", n*(p1+new_free)/rate, "s")
hosts,conc=2,200
print("typical 0.5 s, ten checks:", 10*n*(p1+new_free)*0.5/(hosts*conc), "s")
print("worst 15 s, ten checks, P4 only after P1 succeeds (P1 timeouts only):", 10*n*p1*15/(hosts*conc)/60, "min")
print("worst 15 s, ten checks, everything times out:", 10*n*(p1+new_free)*15/(hosts*conc)/60, "min")
# P2
groups=12; print("P2: up to", groups, "+", groups-2, "=", groups+groups-2, "connections (no real-share retry for ffdhe)")
# Records
for kb in [3.3, 8]:
    print(f"records at {kb} KB, 860,000/day, 1%: {860000*0.01*kb/1024:.1f} MB/day; month {860000*0.01*kb*30/1024/1024:.2f} GB")
# Effort
C={"codec":14,"codec tests":6,"P4+integration":10,"P6":6,"P2":6,"recording":8,"checker":8,"lab expected":8,"V1b":12,"hypercare":4,"release":2}
P={"hypercare":8,"lab infra":16,"lab other images":6,"panel":12,"job v2+report":8,"record storage":4,"stage0 deferred":4.5,"release":2}
print("C", sum(C.values()), "of 88; P", sum(P.values()))
# Cost
ci_min = 20*(30 + 10*22)   # nightly every day + 10 PR runs per working day (22/month), 20 min each
over = max(0, ci_min-3000)*0.008
print("CI minutes/month", ci_min, "overage $", round(over,2), "lab host 13.86 total", round(over+13.86,2))
# Added: Wilson threshold, panel false-block rate and power (Poisson churn model)
x=next(x for x in range(990,1001) if wilson(x,1000)[0]>=0.99); print("min agreeing hosts for a 95% lower bound >= 99%:", x)
def pois(k,l): return math.exp(-l + k*math.log(l) - math.lgamma(k+1))
for lam in [3,9,15,30]:
    fb=sum(pois(a,lam)*pois(b,lam) for a in range(150) for b in range(150) if b-a>15)
    pw={k: round(sum(pois(a,lam)*pois(b,lam+k) for a in range(150) for b in range(200) if b-a>15),3) for k in [10,15,20,30]}
    print(f"churn {lam}/3000: false block {fb:.1e}; power by regression size {pw}")

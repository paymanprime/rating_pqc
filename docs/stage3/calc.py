import math
from datetime import date, timedelta
def wilson(x,n,z=1.959964):
    p=x/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return c-h, c+h
print("== V2 attribution precision (Wilson 95%)")
for n,x in [(300,285),(300,291),(300,297),(100,95),(100,98),(150,147),(150,143),(50,48)]:
    lo,hi=wilson(x,n); print(f"  {x}/{n} = {x/n:.1%}: {lo:.1%} .. {hi:.1%}")
# smallest n with all correct giving lower bound >= 0.95, and with 1 error
for errs in (0,1,2):
    n=next(n for n in range(10,2000) if wilson(n-errs,n)[0]>=0.95)
    print(f"  lower bound >= 95% needs n={n} with {errs} errors")
# Cohen's kappa SE approx for two labellers, n=300, po=0.95, pe=0.6
po,pe,n=0.95,0.6,300
k=(po-pe)/(1-pe); se=math.sqrt(po*(1-po)/(n*(1-pe)**2))
print(f"  kappa {k:.3f} +- {1.96*se:.3f}")
print("== V4 stability")
# one endpoint flipping hybrid<->classical in the worked example
for name,w,g,dk in [("api (CDN edge)",1.0,0.5,0.7),("sftp/origin",1.0,1.0,0.7),("login",0.6,1.0,0.7),("portal",0.27,0.5,0.7)]:
    dS1=w*g*dk/4.23; print(f"  flip on {name}: dS1 {dS1:.4f} -> dR {25*dS1:.2f} points")
# ICC: within-supplier SD allowed for ICC>=0.95 given between SD
for sb in (8,10,12,15):
    print(f"  between SD {sb}: ICC>=0.95 needs within SD <= {sb*math.sqrt(0.05/0.95):.2f}")
# connections in V4
eps, per_day, days = 300, 15, 7
print(f"  V4 load: {eps} endpoints x {per_day}/day x {days} = {eps*per_day*days:,} connections; per endpoint {per_day} <= 30")
# majority of three: probability a single-region flip with prob p per region changes the majority
for p in (0.01,0.05,0.10):
    maj = 3*p*p*(1-p)+p**3
    print(f"  per-region flip prob {p:.2f}: majority flips with prob {maj:.4f}")
print("== effort")
C={"C14 triage hand check":3,"C1 engine, profiles":16,"C2 snapshot builder":12,"C3 SSH":8,"C4 mail":8,"C5 DNSSEC, OIDC":10,"C6 triage":6,"C7 grading":8,
   "C8 V2":9,"C9 V4":8,"C10 change rules":6,"C11 import, attribution":4,"C12 review":10,"C13 releases":4}
P={"P1 tenancy":16,"P2 sign-in":13.5,"P3 import":6,"P4 questions, uploads":18,"P5 campaigns":14,"P6 portal":8,"P7 scheduler, fleet":20,
   "P8 sandbox":7,"P9 grading queue":6,"P10 triage list, file":10,"P11 staging":8,"P12 notifications":3,"P13 port 25":2,"P14 releases":6,"P15 audit export":1}
print("  C", sum(C.values()), "of 120;  P", sum(P.values()), "of", 27.5+120)
r1a_p = 16+9.5+2 + 6+18+6+8+2   # by Fri 15 Jan, including the R1a release
print("  P before R1a:", r1a_p, "of", 27.5+40)
print("== bootstrap compute")
ns_per_rating=5687772; draws=5000*(6+34)
print(f"  {ns_per_rating/draws:.1f} ns per draw")
for sup,ep,it in [(500,8,34),(8925,8,34)]:
    d=sup*5000*(ep+it); print(f"  {sup} suppliers: {d/1e9:.2f} billion draws, {d*ns_per_rating/draws/1e9:.0f} s on one core")
print("  2.7 billion draws:", round(2.7e9*ns_per_rating/draws/1e9), "s on one core")
print("== campaign dates")
s=date(2027,1,19)
for d in (7,14,20): print(f"  day {d}: {s+timedelta(days=d)}")
print("  MLK day 2027:", [date(2027,1,d) for d in range(15,22) if date(2027,1,d).weekday()==0])
print("== monitoring volume, January")
for sup in (250,500):
    c=sup*8*7.39; print(f"  {sup} suppliers x 8 endpoints x 7.39 = {c:,.0f} connections a day, {c/86400:.2f}/s")
for x,n in [(148,150),(149,150),(150,150)]:
    lo,hi=wilson(x,n); print(f"  {x}/{n}: {lo:.1%} .. {hi:.1%}")

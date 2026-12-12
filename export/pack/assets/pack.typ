// Regulator pack, one part per PDF. Reads pack.json and the input "part";
// every value from the data is shown as text, never evaluated as markup.
// No imports, no network.
#let data = json("pack.json")
#let part = sys.inputs.at("part", default: "method")

#let ink = rgb("#1b1f24")
#let muted = rgb("#5b6470")
#let hair = rgb("#d9dde3")
#let panel = rgb("#f5f6f8")

#let titles = (
  method: "Method summary",
  portfolio: "Portfolio figures",
  triage: "Triage list",
  actions: "Open actions",
  evidence: "Evidence index",
)

#set document(title: "Regulator pack: " + titles.at(part, default: part))
#set page(paper: "a4", flipped: part in ("triage", "evidence", "actions"), margin: (x: 14mm, top: 16mm, bottom: 16mm),
  footer: context [
    #set text(size: 7pt, fill: muted)
    #data.tenant_name, as of #data.as_of #h(1fr) #data.version, #titles.at(part, default: part) #h(1fr) Page #counter(page).display() of #counter(page).final().first()
  ])
#set text(font: "IBM Plex Sans", size: 8pt, fill: ink, lang: "en")
#set par(justify: false, leading: 0.5em)
#show heading.where(level: 1): set text(size: 16pt)
#show heading.where(level: 2): it => block(above: 12pt, below: 5pt, stroke: (top: 0.5pt + hair), inset: (top: 5pt), width: 100%, text(size: 10.5pt, weight: "bold", it.body))

#let arr(x) = if x == none { () } else { x }
#let s(x) = if x == none { "" } else if type(x) == str { x } else { str(x) }
#let num(x) = if x == none { "" } else { str(calc.round(x, digits: 2)) }

#let grid-table(cols, header, rows) = table(
  columns: cols,
  stroke: (x, y) => if y == 0 { (bottom: 0.6pt + ink) } else { (bottom: 0.3pt + hair) },
  inset: (x: 3pt, y: 2.5pt),
  fill: (x, y) => if y == 0 { panel },
  ..header.map(h => text(weight: "bold", h)),
  ..rows.flatten().map(c => s(c)),
)

= #titles.at(part, default: part)
#text(fill: muted)[#data.tenant_name · as of #data.as_of · generated #s(data.generated).slice(0, 16) UTC · profile #data.method.profile]

#v(4pt)
#block(fill: panel, inset: 6pt, radius: 2pt, width: 100%)[
  This part is one file of a regulator pack whose signed manifest lists every file with its SHA-256. Verify the pack, not this page: the manifest's ML-DSA-65 signature and the published key decide what is authentic.
]

#if part == "method" [
  == The method
  #for v in arr(data.method.versions) [Rating method #v. ]
  Profile #data.method.profile (SHA-256 #raw(data.profile_hash)).

  == Weights and grades
  #grid-table((auto, auto), ("Item", "Value"),
    data.method.weights.pairs().map(p => ("Dimension weight " + p.at(0), num(p.at(1)))) +
    data.method.grades.pairs().map(p => ("Grade " + p.at(0), num(p.at(1)))) +
    (("Grader spread σr", num(data.method.sigma_r)),))

  == Bands
  #for b in arr(data.method.bands) [- #b]

  == Notes
  #for n in arr(data.method.notes) [- #n]

  == Where a supervisor finds the evidence
  #for m in arr(data.mappings) [
    === #m.title
    #text(fill: muted)[#m.status. #m.notice]
    #grid-table((auto, 1fr, auto, 2fr), ("Provision", "Topic", "Parts", "Note"),
      arr(m.requirements).map(r => (r.ref, r.topic, arr(r.parts).join(", "), r.note)))
  ]
] else if part == "portfolio" [
  #let f = data.portfolio
  #grid-table((auto, auto), ("Figure", "Value"), (
    ("Suppliers on the list", s(f.suppliers)), ("Rated", s(f.rated)),
    ("Mean score", num(f.mean_score)), ("Mean observed part", num(f.mean_observed)), ("Mean attested part", num(f.mean_attested)),
    ("Mean coverage", num(f.mean_coverage)), ("Open disputes", s(f.open_disputes)), ("Verified or assessed items", s(f.verified_items)),
  ))
  == By band
  #grid-table((auto, auto), ("Band", "Suppliers"), f.by_band.pairs().map(p => (p.at(0), s(p.at(1)))))
  == By triage class
  #grid-table((auto, auto), ("Class", "Suppliers"), f.by_triage.pairs().map(p => (p.at(0), s(p.at(1)))))
] else if part == "triage" [
  #grid-table((1.4fr, 0.8fr, auto, auto, auto, auto, auto, auto, 2fr, auto, auto),
    ("Supplier", "Label", "Band", "Score", "Interval", "Observed", "Attested", "Class", "Reason", "Required by", "Rated"),
    arr(data.triage).map(t => (t.supplier, t.label, t.band, num(t.score), num(t.lo) + "–" + num(t.hi), num(t.observed), num(t.attested),
      t.triage_class, t.triage_reason, t.required_by, t.rated)))
] else if part == "actions" [
  #grid-table((1.4fr, auto, 1.4fr, 3fr, auto), ("Supplier", "Kind", "Ref", "Detail", "Since"),
    arr(data.actions).map(a => (a.supplier, a.kind, a.ref, a.detail, a.since)))
] else if part == "evidence" [
  #grid-table((1.2fr, 1fr, auto, auto, 1.2fr, 2.4fr, auto, 1fr), ("Supplier", "Item", "Kind", "Grade", "Source", "Detail", "Date", "SHA-256"),
    arr(data.evidence).map(e => (e.supplier, e.item, e.kind, e.grade, e.source, e.detail, e.date, if e.at("sha256", default: none) == none { "" } else { s(e.sha256).slice(0, calc.min(16, s(e.sha256).len())) })))
]

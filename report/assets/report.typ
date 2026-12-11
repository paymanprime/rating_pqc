// Free-check report, PDF. Reads report.json; every value from it is shown as
// text (strings are never evaluated as markup). No imports, no network.
#let data = json("report.json")

#let ink = rgb("#1b1f24")
#let muted = rgb("#5b6470")
#let hair = rgb("#d9dde3")
#let panel = rgb("#f5f6f8")
#let classcolor = (
  B: (rgb("#b42318"), rgb("#fde8e6")),
  D: (rgb("#a15c00"), rgb("#fdf0dc")),
  C: (rgb("#7a5b00"), rgb("#fbf5d5")),
  A: (rgb("#1e6b3a"), rgb("#e3f3e8")),
  E: (rgb("#4a5462"), rgb("#eceef1")),
  X: (rgb("#4a5462"), rgb("#eceef1")),
)

#set document(title: "Post-quantum readiness check: report")
#set page(paper: "a4", margin: (x: 16mm, top: 18mm, bottom: 18mm),
  footer: context [
    #set text(size: 7.5pt, fill: muted)
    Report #data.check_id #h(1fr) Page #counter(page).display() of #counter(page).final().first()
  ])
#set text(font: "IBM Plex Sans", size: 9pt, fill: ink, lang: "en")
#set par(justify: false, leading: 0.55em)
#show heading.where(level: 1): set text(size: 18pt)
#show heading.where(level: 2): it => block(above: 14pt, below: 6pt, stroke: (top: 0.5pt + hair), inset: (top: 6pt), width: 100%, text(size: 12pt, weight: "bold", it.body))
#show heading.where(level: 3): set text(size: 9.5pt)

#let badge(cls) = {
  let key = if cls in classcolor { cls } else { "X" }
  let (fg, bg) = classcolor.at(key)
  box(fill: bg, inset: (x: 3pt, y: 1.5pt), radius: 2pt, text(fill: fg, weight: "bold", if cls == "" { "–" } else { cls }))
}

// Arrays may arrive as null from JSON; treat that as empty.
#let arr(x) = if x == none { () } else { x }

#let date(s) = if s == none or s == "" { "" } else { s.slice(0, calc.min(10, s.len())) }
#let stamp(s) = if s == none or s == "" { "" } else { s.slice(0, 10) + " " + s.slice(11, calc.min(16, s.len())) }

#text(size: 8pt, fill: muted, upper("Post-quantum readiness check"))
= Supplier report
#text(fill: muted)[Measured #stamp(data.method.measured_from) to #stamp(data.method.measured_to) UTC]

== Summary
#let s = data.summary
#s.endpoints endpoints at #s.suppliers #if s.suppliers == 1 [supplier] else [suppliers]. From 00:00 UTC on 15 March 2027, Chrome and Edge are expected to show a full-page warning on sites whose certificate chain includes a CA key on ECDSA P-256.

#v(4pt)
#table(
  columns: (auto, 1fr, auto, 1fr),
  stroke: none,
  inset: (x: 4pt, y: 3pt),
  badge("B"), [#s.by_class.at("B") expected to warn from 15 March],
  badge("D"), [#s.by_class.at("D") depend on the path browsers build],
  badge("C"), [#s.by_class.at("C") replacement must avoid P-256 CAs],
  badge("A"), [#s.by_class.at("A") meet the 15 March rule],
  badge("E"), [#s.by_class.at("E") no valid path today],
  badge(""), [#s.under_review under review; #s.not_measured not measured],
  [], [#s.hybrid offer hybrid post-quantum key exchange], [], [],
)

#for sp in arr(data.suppliers) [
  == #sp.domain
  #text(fill: muted, sp.summary)
  #table(
    columns: (2.6fr, 0.5fr, 1.5fr, 0.9fr, 1.3fr, 0.8fr, 1fr),
    stroke: (x, y) => (bottom: 0.4pt + hair),
    inset: (x: 3pt, y: 3pt),
    table.header(
      ..("Endpoint", "Class", "CA owner", "Expires", "Key exchange", "Edge", "Findings").map(h => text(size: 7pt, fill: muted, weight: "bold", h))
    ),
    ..for e in arr(sp.endpoints) {
      (
        [#text(weight: "bold", e.host)#if e.at("addresses", default: none) != none [ \ #text(size: 7pt, fill: muted, arr(e.addresses).join(", "))]],
        badge(if e.status == "measured" { e.at("class", default: "") } else { "" }),
        e.at("ca_owner", default: ""),
        e.at("cert_expiry", default: ""),
        e.at("group", default: ""),
        e.at("edge", default: ""),
        arr(e.at("findings", default: none)).map(f => f.code).join(" "),
        table.cell(colspan: 7, text(size: 8pt, fill: muted)[#if e.status == "measured" [#e.headline. ]#e.wording#for f in arr(e.at("findings", default: none)) [ \ #text(weight: "bold", f.code) #f.title#if f.at("detail", default: "") != "" [: #f.detail]#if f.at("sentence", default: "") != "" [. #f.sentence]]]),
      )
    },
  )
  #if sp.at("what_to_ask", default: none) != none [
    #block(fill: panel, inset: 6pt, radius: 2pt, width: 100%)[
      #text(weight: "bold")[What to ask #sp.domain]
      #for a in arr(sp.what_to_ask) [ \ #a]
    ]
  ]
]

#if data.at("not_checked", default: none) != none [
  == Lines not checked
  #table(columns: (auto, 1.5fr, 2fr), stroke: (x, y) => (bottom: 0.4pt + hair), inset: 3pt,
    ..for l in arr(data.not_checked) { (str(l.line), l.input, l.reason) })
]

== Method
#data.method.rule
#table(columns: (auto, 1fr), stroke: none, inset: (x: 3pt, y: 2pt),
  text(fill: muted)[Measured], [#stamp(data.method.measured_from) to #stamp(data.method.measured_to) UTC],
  text(fill: muted)[From], [#arr(data.method.source_addresses).join(", ") (#arr(data.method.regions).join(", "))],
  text(fill: muted)[Probes], [#data.method.probe_version, #data.method.go_version: browser-like, CNSA-level and classical-control hellos#if data.method.at("probe_set", default: "") == "r0.1" [; after a completed handshake, four policy hellos (P4), 2,048-byte classical and hybrid hellos (the drop test) and an obsolete draft-hybrid hello, each closed after the server's first reply]],
  text(fill: muted)[Classifier], [#data.method.classifier_version, report #data.method.template_version],
  text(fill: muted)[Root store], [Chrome Root Store at Chromium commit #data.method.root_store],
)
=== Not measured
#for n in arr(data.method.not_measured) [- #n
]
#if data.method.at("notes", default: none) != none [
  === Notes on this check
  #for n in arr(data.method.notes) [- #n
  ]
]

== Appendix: certificate paths
#for a in arr(data.appendix) [
  === #a.host
  #for p in arr(a.paths) [
    #text(fill: muted, p.label)
    #enum(..arr(p.certificates).map(c => [#text(weight: "bold", c.key) #c.subject#if c.at("fetched", default: false) [ _(fetched)_] \ #text(size: 7pt, fill: muted)[expires #c.not_after · SHA-256 #c.sha256]]))
  ]
]

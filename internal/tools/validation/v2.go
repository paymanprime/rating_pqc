package validation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// Confidence classes and the share of the sample each gets (V2 design).
var (
	V2Classes = []string{"own", "alias", "shared"}
	V2Names   = map[string]string{"own": "high", "alias": "medium", "shared": "low"}
	V2Want    = map[string]int{"own": 150, "alias": 100, "shared": 50}
)

// V2Pass is the lower Wilson bound the high-confidence class must reach.
const V2Pass = 0.95

// V2Item is one attribution to label.
type V2Item struct {
	ID           string            `json:"id"` // A001, ... in the order the sheet shows
	Endpoint     string            `json:"endpoint"`
	Supplier     string            `json:"supplier"`
	SupplierName string            `json:"supplier_name"`
	Domain       string            `json:"domain"`
	Host         string            `json:"host"`
	Port         int               `json:"port"`
	Protocol     string            `json:"protocol"`
	Class        string            `json:"class"` // never shown on the sheet
	Evidence     evidence.Evidence `json:"evidence"`
}

// V2Sample is a drawn sample, kept so the labels can be scored against it.
type V2Sample struct {
	Run     string         `json:"run"`
	Seed    string         `json:"seed"`
	Drawn   time.Time      `json:"drawn"`
	Tenants []string       `json:"tenants"`
	Want    map[string]int `json:"want"`
	Items   []V2Item       `json:"items"`
}

func rank(seed, id string) string {
	s := sha256.Sum256([]byte(seed + "\x00" + id))
	return hex.EncodeToString(s[:])
}

// DrawV2 draws the sample from the discovered endpoints of the tenants'
// suppliers: want[class] of each, chosen by a hash of the seed and the
// endpoint, then shown in an order that hides the class.
func DrawV2(ctx context.Context, db *sql.DB, run, seed string, tenants []string, want map[string]int, now time.Time) (*V2Sample, error) {
	byID := map[string]V2Item{}
	for _, t := range tenants {
		err := tenancy.Tx(ctx, db, tenancy.ForTenant(t), func(tx *sql.Tx) error {
			rs, err := tx.QueryContext(ctx, `SELECT e.id::text, s.id::text, s.name, s.domain, e.host, e.port, e.protocol, e.attribution, e.evidence
				FROM pqr.endpoint e JOIN pqr.supplier s ON s.id = e.supplier_id
				JOIN pqr.tenant_supplier ts ON ts.supplier_id = s.id AND ts.tenant_id = $1
				WHERE e.tenant_id IS NULL AND e.source = 'discovered' AND e.removed_at IS NULL AND e.attribution IN ('own', 'alias', 'shared')`, t)
			if err != nil {
				return err
			}
			defer rs.Close()
			for rs.Next() {
				var it V2Item
				var ev []byte
				if err := rs.Scan(&it.Endpoint, &it.Supplier, &it.SupplierName, &it.Domain, &it.Host, &it.Port, &it.Protocol, &it.Class, &ev); err != nil {
					return err
				}
				_ = json.Unmarshal(ev, &it.Evidence) // an endpoint recorded before evidence was kept shows what the row has
				if it.Evidence.Host == "" {
					it.Evidence.Host, it.Evidence.Domain = it.Host, it.Domain
				}
				byID[it.Endpoint] = it
			}
			return rs.Err()
		})
		if err != nil {
			return nil, fmt.Errorf("validation: tenant %s: %w", t, err)
		}
	}
	s := &V2Sample{Run: run, Seed: seed, Drawn: now.UTC(), Tenants: tenants, Want: want}
	for _, c := range V2Classes {
		var pool []V2Item
		for _, it := range byID {
			if it.Class == c {
				pool = append(pool, it)
			}
		}
		sort.Slice(pool, func(i, j int) bool { return rank(seed, pool[i].Endpoint) < rank(seed, pool[j].Endpoint) })
		if len(pool) > want[c] {
			pool = pool[:want[c]]
		}
		s.Items = append(s.Items, pool...)
	}
	sort.Slice(s.Items, func(i, j int) bool {
		return rank(seed+"/order", s.Items[i].Endpoint) < rank(seed+"/order", s.Items[j].Endpoint)
	})
	for i := range s.Items {
		s.Items[i].ID = fmt.Sprintf("A%03d", i+1)
	}
	return s, nil
}

// Short reports classes with fewer attributions than wanted.
func (s *V2Sample) Short() []string {
	n := map[string]int{}
	for _, it := range s.Items {
		n[it.Class]++
	}
	var out []string
	for _, c := range V2Classes {
		if n[c] < s.Want[c] {
			out = append(out, fmt.Sprintf("%s confidence: %d of %d", V2Names[c], n[c], s.Want[c]))
		}
	}
	return out
}

// SheetCSV is the labelling sheet as a spreadsheet: the evidence, and empty
// label and note columns. The class is not on it.
func SheetCSV(s *V2Sample, labeller string) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"id", "supplier", "supplier_domain", "endpoint", "found_by", "alias_chain", "addresses", "cdn", "certificate_names", "label", "note"})
	for _, it := range s.Items {
		_ = w.Write([]string{it.ID, it.SupplierName, it.Domain, fmt.Sprintf("%s:%d/%s", it.Host, it.Port, it.Protocol), it.Evidence.Source,
			strings.Join(it.Evidence.CNAMEs, " > "), strings.Join(it.Evidence.Addrs, " "), it.Evidence.Edge, strings.Join(it.Evidence.CertNames, " "), "", ""})
	}
	w.Flush()
	return b.Bytes()
}

var sheetPage = template.Must(template.New("v2").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>V2 labelling: {{.Run}} ({{.Labeller}})</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{font:15px/1.45 system-ui,sans-serif;margin:0 auto;max-width:60rem;padding:1.5rem;color:#1d1d1f}
h1{font-size:1.3rem}.item{border:1px solid #d2d2d7;border-radius:8px;padding:.8rem 1rem;margin:.8rem 0}
.item.done{border-color:#86b386}dl{display:grid;grid-template-columns:11rem 1fr;gap:.2rem .8rem;margin:.5rem 0}
dt{color:#555}dd{margin:0;word-break:break-all}code{font-size:.92em}
label{margin-right:1.2rem}input[type=text]{width:100%;box-sizing:border-box;margin-top:.4rem;padding:.3rem}
.bar{position:sticky;top:0;background:#fff;padding:.6rem 0;border-bottom:1px solid #d2d2d7;display:flex;gap:1rem;align-items:center}
button{font:inherit;padding:.35rem .9rem}
</style></head><body>
<h1>Does each endpoint belong to the supplier named?</h1>
<p>Label every attribution from the evidence below, without consulting the other labeller. "Supplier's" means the
supplier operates the service or it runs under the supplier's control on someone else's platform. Use the note for
anything uncertain. Your labels stay in this browser until you download them.</p>
<div class="bar"><span id="count"></span><button id="dl" type="button">Download labels (CSV)</button></div>
{{range .Items}}<div class="item" id="{{.ID}}"><strong>{{.ID}}</strong>
<dl><dt>Supplier</dt><dd>{{.SupplierName}} ({{.Domain}})</dd>
<dt>Endpoint</dt><dd><code>{{.Host}}:{{.Port}}/{{.Protocol}}</code></dd>
<dt>Found by</dt><dd>{{.Evidence.Source}}</dd>
<dt>Alias chain</dt><dd>{{if .Evidence.CNAMEs}}<code>{{.Host}}</code>{{range .Evidence.CNAMEs}} &rarr; <code>{{.}}</code>{{end}}{{else}}none{{end}}</dd>
<dt>Addresses</dt><dd>{{range .Evidence.Addrs}}<code>{{.}}</code> {{else}}not recorded{{end}}</dd>
<dt>CDN</dt><dd>{{if .Evidence.Edge}}{{.Evidence.Edge}}{{else}}none detected{{end}}</dd>
<dt>Certificate names</dt><dd>{{range .Evidence.CertNames}}<code>{{.}}</code> {{else}}none recorded{{end}}</dd></dl>
<label><input type="radio" name="{{.ID}}" value="yes"> Supplier's</label>
<label><input type="radio" name="{{.ID}}" value="no"> Not the supplier's</label>
<input type="text" name="{{.ID}}-note" placeholder="Note (optional)" aria-label="Note for {{.ID}}">
</div>{{end}}
<script>
(function(){
var KEY="pqr-v2-{{.Run}}-{{.Labeller}}",ids=[{{range $i, $x := .Items}}{{if $i}},{{end}}{{$x.ID}}{{end}}],st={};
try{st=JSON.parse(localStorage.getItem(KEY)||"{}")}catch(e){}
function save(){try{localStorage.setItem(KEY,JSON.stringify(st))}catch(e){}}
function count(){var n=0;ids.forEach(function(id){var d=st[id]&&st[id].label;if(d)n++;document.getElementById(id).classList.toggle("done",!!d)});
document.getElementById("count").textContent=n+" of "+ids.length+" labelled"}
ids.forEach(function(id){var s=st[id]||{};
document.querySelectorAll('input[name="'+id+'"]').forEach(function(r){r.checked=(r.value===s.label);
r.addEventListener("change",function(){st[id]=st[id]||{};st[id].label=r.value;save();count()})});
var n=document.querySelector('input[name="'+id+'-note"]');n.value=s.note||"";
n.addEventListener("input",function(){st[id]=st[id]||{};st[id].note=n.value;save()})});
function q(v){return '"'+String(v||"").replace(/"/g,'""')+'"'}
document.getElementById("dl").addEventListener("click",function(){
var rows=["id,label,note"];ids.forEach(function(id){var s=st[id]||{};rows.push([id,s.label||"",q(s.note)].join(","))});
var a=document.createElement("a");a.href=URL.createObjectURL(new Blob([rows.join("\n")+"\n"],{type:"text/csv"}));
a.download="v2-{{.Run}}-{{.Labeller}}.csv";document.body.appendChild(a);a.click();a.remove()});
count()})();
</script></body></html>
`))

// SheetHTML is the labelling page: one self-contained file per labeller.
func SheetHTML(s *V2Sample, labeller string) ([]byte, error) {
	var b bytes.Buffer
	err := sheetPage.Execute(&b, struct {
		*V2Sample
		Labeller string
	}{s, labeller})
	return b.Bytes(), err
}

// Label is one labeller's verdict on an item.
type Label struct {
	Yes  bool
	Note string
}

// ReadLabels reads a completed sheet: a CSV with "id" and "label" columns
// (yes or no) and optionally "note", in any order. Every item must be
// labelled, once.
func ReadLabels(r io.Reader, s *V2Sample, partial bool) (map[string]Label, error) {
	rows, err := csv.NewReader(r).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("validation: empty sheet")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\uFEFF")))] = i
	}
	idc, ok1 := col["id"]
	lc, ok2 := col["label"]
	if !ok1 || !ok2 {
		return nil, errors.New("validation: the sheet needs id and label columns")
	}
	nc, hasNote := col["note"]
	known := map[string]bool{}
	for _, it := range s.Items {
		known[it.ID] = true
	}
	out := map[string]Label{}
	for n, row := range rows[1:] {
		if idc >= len(row) || lc >= len(row) {
			return nil, fmt.Errorf("validation: row %d is short", n+2)
		}
		id := strings.TrimSpace(row[idc])
		if !known[id] {
			return nil, fmt.Errorf("validation: row %d: %q is not in the sample", n+2, id)
		}
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("validation: %s is labelled twice", id)
		}
		var l Label
		switch strings.ToLower(strings.TrimSpace(row[lc])) {
		case "yes":
			l.Yes = true
		case "no":
		case "":
			if partial {
				continue
			}
			return nil, fmt.Errorf("validation: %s is not labelled", id)
		default:
			return nil, fmt.Errorf("validation: %s: label %q, want yes or no", id, row[lc])
		}
		if hasNote && nc < len(row) {
			l.Note = strings.TrimSpace(row[nc])
		}
		out[id] = l
	}
	if !partial && len(out) != len(s.Items) {
		var missing []string
		for _, it := range s.Items {
			if _, ok := out[it.ID]; !ok {
				missing = append(missing, it.ID)
			}
		}
		return nil, fmt.Errorf("validation: %d items not labelled: %s", len(missing), strings.Join(missing, " "))
	}
	return out, nil
}

// V2Class is one confidence class's measured precision.
type V2Class struct {
	Class          string
	Correct, N     int
	Lo, Hi, Attrib float64 // Attrib: a_e, the lower bound rounded down to three places
}

// V2Report is the analysis.
type V2Report struct {
	Kappa, KappaSE float64
	RawAgreement   float64
	Disagreements  []string          // item IDs
	Resolved       map[string]string // ID -> the recorded resolution
	Unresolved     []string
	Classes        []V2Class
	Pass           bool
}

// ScoreV2 compares two labellers, applies the recorded resolutions of their
// disagreements (agreed: the settled labels, each with a note), and measures
// each class's precision.
func ScoreV2(s *V2Sample, a, b, agreed map[string]Label) *V2Report {
	rep := &V2Report{Resolved: map[string]string{}}
	var la, lb []bool
	final := map[string]bool{}
	for _, it := range s.Items {
		x, y := a[it.ID], b[it.ID]
		la, lb = append(la, x.Yes), append(lb, y.Yes)
		if x.Yes == y.Yes {
			final[it.ID] = x.Yes
			continue
		}
		rep.Disagreements = append(rep.Disagreements, it.ID)
		if g, ok := agreed[it.ID]; ok && g.Note != "" {
			final[it.ID] = g.Yes
			rep.Resolved[it.ID] = fmt.Sprintf("%s: %s", map[bool]string{true: "supplier's", false: "not the supplier's"}[g.Yes], g.Note)
		} else {
			rep.Unresolved = append(rep.Unresolved, it.ID)
		}
	}
	rep.RawAgreement = 1 - float64(len(rep.Disagreements))/float64(len(s.Items))
	rep.Kappa, rep.KappaSE, _ = Kappa(la, lb)
	for _, c := range V2Classes {
		var k, n int
		for _, it := range s.Items {
			if it.Class != c {
				continue
			}
			if yes, ok := final[it.ID]; ok {
				n++
				if yes {
					k++
				}
			}
		}
		lo, hi := Wilson(k, n)
		rep.Classes = append(rep.Classes, V2Class{Class: c, Correct: k, N: n, Lo: lo, Hi: hi, Attrib: math.Floor(lo*1000) / 1000})
	}
	rep.Pass = len(rep.Unresolved) == 0 && len(rep.Classes) > 0 && rep.Classes[0].N > 0 && rep.Classes[0].Lo >= V2Pass
	return rep
}

// Markdown renders the report.
func (r *V2Report) Markdown(s *V2Sample) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# V2 attribution: %s\n\nSample drawn %s from %d buyers' suppliers (seed %q), %d attributions.\n\n",
		s.Run, s.Drawn.Format("2006-01-02 15:04 MST"), len(s.Tenants), s.Seed, len(s.Items))
	fmt.Fprintf(&b, "Labeller agreement: %.1f%% raw, Cohen's kappa %.3f ± %.3f.\n\n", 100*r.RawAgreement, r.Kappa, 1.96*r.KappaSE)
	b.WriteString("| Confidence | Class | Correct | 95% Wilson interval | a_e |\n|---|---|---|---|---|\n")
	for _, c := range r.Classes {
		fmt.Fprintf(&b, "| %s | %s | %d of %d | %.1f–%.1f%% | %.3f |\n", V2Names[c.Class], c.Class, c.Correct, c.N, 100*c.Lo, 100*c.Hi, c.Attrib)
	}
	if len(r.Disagreements) > 0 {
		b.WriteString("\n## Disagreements\n\n")
		for _, id := range r.Disagreements {
			if res, ok := r.Resolved[id]; ok {
				fmt.Fprintf(&b, "- %s: %s\n", id, res)
			} else {
				fmt.Fprintf(&b, "- %s: **not yet settled**\n", id)
			}
		}
	}
	b.WriteString("\n## Verdict\n\n")
	switch {
	case len(r.Unresolved) > 0:
		fmt.Fprintf(&b, "Not yet: %d disagreements need a settled label and a note in the agreed sheet.\n", len(r.Unresolved))
	case r.Pass:
		fmt.Fprintf(&b, "Pass: the high-confidence class's lower bound is %.1f%%, at least %.0f%%.\n", 100*r.Classes[0].Lo, 100*V2Pass)
	default:
		fmt.Fprintf(&b, "Fail: the high-confidence class's lower bound is %.1f%%, below %.0f%%.\n", 100*r.Classes[0].Lo, 100*V2Pass)
	}
	if len(r.Unresolved) == 0 {
		b.WriteString("\nSet each class's a_e in `evidence.Attribution` to the value above, with a method note (Stage 3 plan, V2 rule).\n")
	}
	return b.String()
}

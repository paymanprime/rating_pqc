package classify

import (
	"sort"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/policy"
)

// CodecObs is one Stage 2 codec hello (P4 or P6) with the region and attempt
// it came from.
type CodecObs struct {
	Region  string
	Attempt int
	Obs     codecprobe.Observation
}

// Stage 2 finding codes (Stage 2 plan, table "Findings added or refined in R0.1").
const (
	FindPOL    = "POL"    // the P4 class, unless inconclusive
	FindSPLIT  = "SPLIT"  // large hellos lost, from both regions
	FindPQLOST = "PQLOST" // the large hybrid hello lost, from both regions
	FindDRAFT  = "DRAFT"  // the obsolete draft hybrid accepted
)

// Stage2Result is what the R0.1 probes show about an endpoint.
type Stage2Result struct {
	Ran         bool                     // any codec hello was sent
	Policy      policy.Class             // P4, or Inconclusive
	Drop        codecprobe.DropFinding   // after the two-region rule
	DropRegions []codecprobe.DropFinding // per region, first region first
	Draft       bool
}

type regionHellos struct {
	region  string
	attempt int
	byName  map[string]*codecprobe.Observation
	p1c     codecprobe.P1
	haveP1c bool
}

// Stage2 reads the codec hellos and P1c, region by region.
func Stage2(in EndpointInput) Stage2Result {
	res := Stage2Result{Policy: policy.Inconclusive, Drop: codecprobe.DropNotMeasured}
	if len(in.Codec) == 0 {
		return res
	}
	res.Ran = true
	regions := map[string]*regionHellos{}
	for i := range in.Codec {
		c := &in.Codec[i]
		r := regions[c.Region]
		if r == nil {
			r = &regionHellos{region: c.Region, attempt: c.Attempt, byName: map[string]*codecprobe.Observation{}}
			regions[c.Region] = r
		}
		if c.Attempt < r.attempt {
			r.attempt = c.Attempt
		}
		r.byName[c.Obs.Probe] = &c.Obs
		if codecprobe.DraftAccepted(&c.Obs) {
			res.Draft = true
		}
	}
	for _, o := range in.Obs {
		if o.Probe != "P1c" {
			continue
		}
		if r := regions[o.Region]; r != nil && (!r.haveP1c || o.Outcome == "ok") {
			r.p1c, r.haveP1c = codecprobe.P1{Outcome: o.Outcome, Group: o.CurveID}, true
		}
	}
	order := make([]*regionHellos, 0, len(regions))
	for _, r := range regions {
		order = append(order, r)
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].attempt != order[j].attempt {
			return order[i].attempt < order[j].attempt
		}
		return order[i].region < order[j].region
	})
	// P4: the first region that sent all four hellos and reached a class.
	for _, r := range order {
		if c := codecprobe.ClassifyP4(r.byName, r.p1c); c != policy.Inconclusive {
			res.Policy = c
			break
		}
	}
	// The drop test: each region's pattern, then the two-region rule.
	for _, r := range order {
		if r.byName[codecprobe.LC] == nil {
			continue
		}
		d := codecprobe.Drop(codecprobe.StatusOfP1(r.p1c), codecprobe.StatusOf(r.byName[codecprobe.LC]), codecprobe.StatusOf(r.byName[codecprobe.H1]))
		res.DropRegions = append(res.DropRegions, d)
	}
	switch len(res.DropRegions) {
	case 0:
	case 1:
		res.Drop = res.DropRegions[0]
		if codecprobe.NeedsSecondRegion(res.Drop) {
			res.Drop = codecprobe.DropInconclusive // a loss not repeated from the second region does not count
		}
	default:
		res.Drop = codecprobe.CombineRegions(res.DropRegions[0], res.DropRegions[1])
	}
	return res
}

// PolicyWording is POL's sentence for each class (Stage 2 plan, tables
// "P4 classes" and "Wording"). M owns the wording and C checks each sentence
// claims no more than the rule shows; a change here changes Version.
func PolicyWording(c policy.Class) string {
	switch c {
	case policy.Required:
		return "This server refuses clients that do not offer hybrid post-quantum key exchange."
	case policy.RetriesForPQ:
		return "When a client offers hybrid key exchange without sending a hybrid key, this server asks for one. It still serves clients that do not support hybrid key exchange."
	case policy.PrefersPQ:
		return "This server uses hybrid key exchange whenever a client sends a hybrid key, and otherwise accepts a classical one without asking."
	case policy.ClientLed:
		return "This server follows the client's preference: it uses hybrid key exchange when the client lists it first."
	case policy.ClassicalFirst:
		return "This server supports hybrid key exchange, but gives a browser-like client a classical group. Changing the server's group order would fix this; no upgrade is needed."
	case policy.NoHybrid:
		return "This server does not support hybrid key exchange. A software upgrade is needed before it can offer it."
	}
	return ""
}

// PolicyHeadline is the short label for a P4 class.
func PolicyHeadline(c policy.Class) string {
	switch c {
	case policy.Required:
		return "Post-quantum required"
	case policy.RetriesForPQ:
		return "Retries for the hybrid"
	case policy.PrefersPQ:
		return "Prefers the hybrid"
	case policy.ClientLed:
		return "Client-led"
	case policy.ClassicalFirst:
		return "Classical first"
	case policy.NoHybrid:
		return "No hybrid"
	}
	return "Inconclusive"
}

// Stage 2 finding sentences (Stage 2 plan, "Wording").
const (
	SplitWording  = "From both of our test locations, a ClientHello larger than one network packet got no answer, whether or not it offered post-quantum key exchange. Browsers that send post-quantum key shares send hellos of this size. A firewall, load balancer or server on the path is the likely cause."
	PQLostWording = "Large classical hellos were answered, but the same-sized hello offering hybrid key exchange got no answer. Something on the path appears to reject the hybrid offer itself."
	DraftWording  = "This server still accepts X25519Kyber768Draft00, the pre-standard hybrid that the hybrid key-exchange standard records as obsolete. Current browsers no longer offer it."
)

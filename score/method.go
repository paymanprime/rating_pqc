package score

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"math/rand/v2"
)

// Fresh is a grace period and half-life in days. HalfLife 0 means the factor
// is 1 while the item is active and 0 otherwise (validated-module certificates).
type Fresh struct{ Grace, HalfLife float64 }

// Method holds every constant of the method. Its version is stored with each rating.
type Method struct {
	Version   string
	W         [7]float64 // W[1]..W[6]
	N0        float64
	Mu1, Mu2  float64
	GammaEdge float64
	G         [5]float64 // g(E0)..g(E4)
	Fresh     map[string]Fresh
	SigmaR    float64
	B         int        // bootstrap resamples
	PLo, PHi  float64    // percentiles
	Bands     []BandEdge // descending
	RhoContra float64    // reliability of other claims on a contradicted artefact
	// DiscoveredOmega caps the role weight of an endpoint discovery found
	// until a buyer confirms its role (method 1.0); 0 means no cap (0.9).
	// From 1.1 it caps an authentication asset the buyer has not declared.
	DiscoveredOmega float64

	// Assets: token-signing and DNSSEC key sets join dimension 2 (method
	// 1.1). Earlier methods ignore them and say so (ASSETSUNSCORED).
	Assets bool
	// From method 1.1, a DNSSEC zone counts in dimension 2 only if its level
	// is at most DNSSECPenaltyMax (an algorithm already disallowed) or at
	// least DNSSECCreditMin (post-quantum). Between the two it is reported
	// (DNSSECNEUTRAL) and left out, so that signing a zone with today's
	// algorithms never lowers a score against leaving it unsigned.
	DNSSECPenaltyMax, DNSSECCreditMin float64
	// MTCFinding: an endpoint that offers a Merkle Tree Certificate is
	// reported (MTCAVAILABLE), with no credit while browsers rely on the
	// X.509 fallback (method 1.1).
	MTCFinding bool
}

type BandEdge struct {
	Min  float64
	Name string
}

// Method09 is version 0.9 as specified in the 5 December plan.
func Method09() Method {
	return Method{
		Version: "0.9.0",
		W:       [7]float64{0, 0.25, 0.20, 0.15, 0.15, 0.15, 0.10},
		N0:      1, Mu1: 0.30, Mu2: 0.25,
		GammaEdge: 0.5,
		G:         [5]float64{0, 0.30, 0.60, 0.85, 1.00},
		Fresh: map[string]Fresh{
			"scan":        {2, 14},
			"statement":   {0, 90},
			"document":    {30, 180},
			"cbom":        {30, 180},
			"module-cert": {0, 0},
			"third-party": {90, 365},
			"observed":    {0, 0},
		},
		SigmaR: 0.15,
		B:      5000,
		PLo:    0.10, PHi: 0.90,
		Bands:     []BandEdge{{80, "A"}, {65, "B"}, {50, "C"}, {35, "D"}, {math.Inf(-1), "E"}},
		RhoContra: 0.5,
	}
}

// SigmaR10 is method 1.0's grader spread. 0.15 stands until V3 measures it
// (sigma_r = sd(r1 - r2) / sqrt 2 over 200 blind pairs); the measured value
// is published with the method and replaces this one before release, as a
// new method version if any rating has used 1.0.0.
const SigmaR10 = 0.15

// Method10 is version 1.0 (Stage 4 plan, "Method paper 1.0"): 0.9's
// structure and constants, with discovered endpoints at role weight 0.3 at
// most until a buyer confirms their role, and the score shown as an observed
// and an attested part.
func Method10() Method {
	m := Method09()
	m.Version = "1.0.0"
	m.SigmaR = SigmaR10
	m.DiscoveredOmega = 0.3
	return m
}

// Method11 is version 1.1 (Stage 5 plan, "Method 1.1"): 1.0 with the keys
// that sign a supplier's identity tokens and its DNS zone in dimension 2,
// Merkle Tree Certificates reported, and the NIST IR 8547 profile.
func Method11() Method {
	m := Method10()
	m.Version = "1.1.0"
	m.Assets = true
	m.DNSSECPenaltyMax, m.DNSSECCreditMin = 0, 0.85
	m.MTCFinding = true
	return m
}

// Methods lists every method this build can compute, oldest first.
func Methods() []Method { return []Method{Method09(), Method10(), Method11()} }

// LookupMethod returns a method by the version a rating names, so a stored
// rating recomputes under the method it was made with.
func LookupMethod(version string) (Method, error) {
	for _, m := range Methods() {
		if m.Version == version {
			return m, nil
		}
	}
	return Method{}, fmt.Errorf("score: no method %q in this build", version)
}

// kindFor gives the default freshness type of an item from its grade.
func kindFor(it *Item) string {
	if it.Kind != "" {
		return it.Kind
	}
	switch it.Grade {
	case E1:
		return "statement"
	case E2:
		return "document"
	case E3:
		return "cbom"
	case E4:
		return "third-party"
	}
	return "statement"
}

// freshness is 2^(-max(0, dt-grace)/h), quantised to 1e-6 so that a last-bit
// difference in Exp2 between platforms cannot change a published figure.
func freshness(f Fresh, days float64, active bool) float64 {
	if f.HalfLife == 0 {
		if active {
			return 1
		}
		return 0
	}
	x := days - f.Grace
	if x <= 0 {
		return 1
	}
	return math.Round(math.Exp2(-x/f.HalfLife)*1e6) / 1e6
}

// band uses the lower bound as displayed, to one decimal, so the band and the
// figure a reader sees can never disagree.
func (m *Method) band(lo float64) string {
	shown := math.Round(lo*10) / 10
	for _, b := range m.Bands {
		if shown >= b.Min {
			return b.Name
		}
	}
	return m.Bands[len(m.Bands)-1].Name
}

// stream is the bootstrap's random source. PCG-DXSM is a published algorithm;
// the bounded integers and the noise are defined here, using only integer and
// correctly rounded float operations, so a supplier can reproduce a rating
// bit for bit on any IEEE 754 machine.
type stream struct{ pcg *rand.PCG }

// newStream seeds from SHA-256 over the method version and snapshot id. The
// profile is left out on purpose: two profiles applied to one snapshot then
// share their random draws, so differences between them are not Monte Carlo noise.
func newStream(method, snapshot string) *stream {
	h := sha256.Sum256([]byte(method + "\x00" + snapshot))
	return &stream{rand.NewPCG(binary.BigEndian.Uint64(h[0:8]), binary.BigEndian.Uint64(h[8:16]))}
}

// intn returns a uniform integer in [0, n) by Lemire's multiply-and-reject method.
func (s *stream) intn(n int) int {
	nn := uint64(n)
	hi, lo := bits.Mul64(s.pcg.Uint64(), nn)
	if lo < nn {
		t := -nn % nn
		for lo < t {
			hi, lo = bits.Mul64(s.pcg.Uint64(), nn)
		}
	}
	return int(hi)
}

// noise is the Irwin-Hall approximation to a standard normal: the sum of twelve
// 53-bit uniforms, less six. Mean 0, variance 1, bounded by 6. The sum is formed
// in integers, so the only rounding is one correctly rounded conversion.
func (s *stream) noise() float64 {
	var sum uint64
	for i := 0; i < 12; i++ {
		sum += s.pcg.Uint64() >> 11
	}
	return float64(sum)*(1.0/(1<<53)) - 6
}

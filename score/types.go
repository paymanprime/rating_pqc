// Package score implements rating methods 0.9, 1.0 and 1.1: six dimensions, policy profiles
// as data, evidence grades, freshness and event invalidation, a seeded
// bootstrap interval, bands from the lower bound, and triage.
//
// Score is a pure function of (Snapshot, Profile, Method). It reads nothing
// else, writes nothing, and gives bit-identical results on every run.
package score

import "time"

// Grade is an evidence grade, E0 to E4.
type Grade int

const (
	E0 Grade = iota // none
	E1              // asserted
	E2              // documented
	E3              // machine-verified
	E4              // independently verified, or directly observed
)

// Key is one signature key in an authentication path, leaf first.
type Key struct {
	Alg   string `json:"alg"`             // ecdsa, rsa, ed25519, ed448, ml-dsa, slh-dsa, lms, xmss, dsa, composite
	Param string `json:"param,omitempty"` // P-256, P-384, P-521, ML-DSA-65, ...
	Bits  int    `json:"bits,omitempty"`  // RSA modulus size
	CA    bool   `json:"ca,omitempty"`
	SHA1  bool   `json:"sha1,omitempty"` // signed with SHA-1
}

// KEX is what the probes saw for key establishment on one endpoint.
type KEX struct {
	Protocol    string   `json:"protocol"`               // tls or ssh
	Group       string   `json:"group,omitempty"`        // TLS: group P1a negotiated (browser-like client)
	PQSupported bool     `json:"pq_supported,omitempty"` // TLS: P4 shows the server supports a hybrid
	Offered     []string `json:"offered,omitempty"`      // SSH: server's KEXINIT list, in order
}

// Endpoint is one supplier endpoint with its latest observation.
type Endpoint struct {
	ID            string    `json:"id"`
	Omega         float64   `json:"omega"`       // role weight
	Attribution   float64   `json:"attribution"` // a_e; 1 for buyer-declared endpoints
	Declared      bool      `json:"declared,omitempty"`
	Confirmed     bool      `json:"confirmed,omitempty"` // a buyer confirmed the role of this discovered endpoint (method 1.0)
	ObservedAt    time.Time `json:"observed_at"`
	Edge          bool      `json:"edge,omitempty"`       // terminated by a CDN
	OriginLeg     Grade     `json:"origin_leg,omitempty"` // grade of evidence for the CDN-to-origin leg
	BrowserFacing bool      `json:"browser_facing,omitempty"`
	KEX           *KEX      `json:"kex,omitempty"` // nil: no successful observation
	Chain         []Key     `json:"chain,omitempty"`
	// MTC: the endpoint served a Merkle Tree Certificate when asked for one
	// (method 1.1 reports it; it earns no credit yet).
	MTC *MTC `json:"mtc,omitempty"`
}

// MTC is what the detector saw: the trust anchor the server listed and the
// leaf's position in its log.
type MTC struct {
	TrustAnchor string `json:"trust_anchor"`
	LogNumber   uint64 `json:"log_number"`
	Index       uint64 `json:"index"`
}

// Item is one question or added item in dimensions 3 to 6.
type Item struct {
	ID           string    `json:"id"`
	Dim          int       `json:"dim"` // 3, 4, 5 or 6
	V            float64   `json:"v"`   // importance
	Applies      bool      `json:"applies"`
	NAReason     string    `json:"na_reason,omitempty"`
	Answered     bool      `json:"answered,omitempty"`
	Rubric       float64   `json:"rubric,omitempty"` // 0, 0.5 or 1
	Grade        Grade     `json:"grade,omitempty"`
	Kind         string    `json:"kind,omitempty"` // freshness type; defaults from the grade
	DatedAt      time.Time `json:"dated_at,omitempty"`
	Active       bool      `json:"active,omitempty"` // validated-module certificate still listed
	Artefact     string    `json:"artefact,omitempty"`
	NoAction     bool      `json:"no_action,omitempty"` // a claim of "not affected" or "no action needed"
	Scope        []string  `json:"scope,omitempty"`     // subjects, e.g. "ca-key:ecdsa-p256"
	Contradicted bool      `json:"contradicted,omitempty"`
}

// Event is a dated ecosystem event from the watch feed.
type Event struct {
	ID    string    `json:"id"`
	Date  time.Time `json:"date"`
	Scope []string  `json:"scope"`
}

// Response is the observed response to one dated event (dimension 4, v=2, E4).
// FirstClean is the first scan after the announcement in which no monitored
// endpoint violates the new rule; nil if that has not happened yet.
type Response struct {
	Event      string     `json:"event"`
	Announced  time.Time  `json:"announced"`
	Enforced   time.Time  `json:"enforced"`
	FirstClean *time.Time `json:"first_clean,omitempty"`
}

// Asset is an authentication key set outside the endpoints' own certificate
// chains, scored in dimension 2 from method 1.1: the keys a supplier's
// identity provider signs tokens with, or the keys that sign its DNS zone.
type Asset struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`  // AssetTokenSigning or AssetDNSSEC
	Omega      float64   `json:"omega"` // role weight
	Declared   bool      `json:"declared,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
	Keys       []Key     `json:"keys"` // every key that can sign; the weakest decides
}

// Asset kinds.
const (
	AssetTokenSigning = "token-signing"
	AssetDNSSEC       = "dnssec"
)

// Snapshot is everything known about one supplier service at one time.
type Snapshot struct {
	ID        string     `json:"id"`
	AsOf      time.Time  `json:"as_of"`
	Endpoints []Endpoint `json:"endpoints"`
	Items     []Item     `json:"items"`
	Events    []Event    `json:"events,omitempty"`
	Responses []Response `json:"responses,omitempty"`
	Assets    []Asset    `json:"assets,omitempty"` // read from method 1.1
}

// Finding is a named observation the rating carries alongside the number.
type Finding struct {
	Code   string    `json:"code"`
	Ref    string    `json:"ref"` // endpoint or item
	Detail string    `json:"detail,omitempty"`
	Date   time.Time `json:"date,omitempty"`
}

// Rating is the result. It names the three inputs it was computed from.
type Rating struct {
	Score, Lo, Hi float64
	// Observed and Attested split Score (they sum to it): dimensions 1 and 2
	// and observed response items, against the supplier's answers in
	// dimensions 3 to 6, whatever their grade (method 1.0's split display).
	Observed, Attested float64
	Coverage           float64
	Covered            int
	Applicable         int
	Band               string
	S                  [7]float64 // S[1]..S[6]
	Neff               float64
	Findings           []Finding
	Method             string
	Profile            string
	ProfileHash        string
	Snapshot           string
}

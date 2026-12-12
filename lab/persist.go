package lab

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
)

// saved is the lab PKI on disk: everything a restarted lab host needs to
// serve the same certificates, so the anchors the application holds stay
// valid. The file holds private keys of a test PKI and is kept mode 0600.
type saved struct {
	Domain  string            `json:"domain"`
	Created time.Time         `json:"created"`
	Anchors [][]byte          `json:"anchors"`
	Files   map[string][]byte `json:"files"`
	Cases   []savedCase       `json:"cases"`
}

type savedCase struct {
	ID         string   `json:"id"`
	Host       string   `json:"host"`
	Chain      [][]byte `json:"chain"`
	Key        []byte   `json:"key"` // PKCS #8
	Curves     []uint16 `json:"curves,omitempty"`
	MaxVersion uint16   `json:"max_version,omitempty"`
}

// Save writes the PKI to path.
func (p *PKI) Save(path string) error {
	s := saved{Domain: p.Domain, Created: time.Now().UTC(), Files: p.Files}
	for _, a := range p.Anchors {
		s.Anchors = append(s.Anchors, a.Raw)
	}
	for _, c := range p.Cases {
		k, err := x509.MarshalPKCS8PrivateKey(c.Key)
		if err != nil {
			return err
		}
		sc := savedCase{ID: c.ID, Host: c.Host, Key: k, MaxVersion: c.MaxVersion}
		for _, x := range c.Chain {
			sc.Chain = append(sc.Chain, x.Raw)
		}
		for _, cv := range c.Curves {
			sc.Curves = append(sc.Curves, uint16(cv))
		}
		s.Cases = append(s.Cases, sc)
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// Load reads a saved PKI and refuses one whose leaves will not last until
// the cutoff or whose cases do not match the matrix.
func Load(path string, now time.Time) (*PKI, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s saved
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if len(s.Cases) != len(Matrix) {
		return nil, fmt.Errorf("lab: saved PKI has %d cases, the matrix %d", len(s.Cases), len(Matrix))
	}
	p := &PKI{Domain: s.Domain, Files: s.Files}
	for _, a := range s.Anchors {
		c, err := x509.ParseCertificate(a)
		if err != nil {
			return nil, err
		}
		p.Anchors = append(p.Anchors, c)
	}
	for i, sc := range s.Cases {
		m := Matrix[i]
		if sc.ID != m.ID {
			return nil, fmt.Errorf("lab: saved case %s where the matrix has %s", sc.ID, m.ID)
		}
		k, err := x509.ParsePKCS8PrivateKey(sc.Key)
		if err != nil {
			return nil, err
		}
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("lab: saved key is not a signer")
		}
		c := Case{ID: sc.ID, Host: sc.Host, About: m.About, Want: m.Want, WantFindings: m.Findings, NotFindings: m.Not, Key: signer, MaxVersion: sc.MaxVersion, Drop: dropFor(sc.ID)}
		for _, d := range sc.Chain {
			x, err := x509.ParseCertificate(d)
			if err != nil {
				return nil, err
			}
			c.Chain = append(c.Chain, x)
		}
		for _, cv := range sc.Curves {
			c.Curves = append(c.Curves, tlsCurve(cv))
		}
		// L2's leaf must still be valid; the others must outlive the cutoff,
		// except L8, which is meant to be expired.
		lf := c.Chain[0]
		if m.ID != "L8" && now.After(lf.NotAfter) {
			return nil, fmt.Errorf("lab: %s's certificate has expired; regenerate the lab", m.ID)
		}
		if m.ID != "L2" && m.ID != "L8" && lf.NotAfter.Before(classify.ChromeP256.Cutoff) {
			return nil, fmt.Errorf("lab: %s's certificate no longer outlives the cutoff", m.ID)
		}
		p.Cases = append(p.Cases, c)
	}
	return p, nil
}

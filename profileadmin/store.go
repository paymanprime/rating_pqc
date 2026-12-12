package profileadmin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// A custom profile (Stage 6 plan, "Enterprise tier: custom profiles") is a
// tenant's copy of one of our published profiles with some levels changed,
// named custom/<tenant>/<name> and versioned. It runs through the same
// engine under the same method; a rating under it is labelled with its name
// and hash, and never leaves the tenant.

// Prefix starts every custom profile's name.
const Prefix = "custom/"

// IsCustom reports whether a profile name is a custom profile's.
func IsCustom(name string) bool { return strings.HasPrefix(name, Prefix) }

// Querier is what the loaders need.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Load returns the profile a tenant's ratings use: a published one by name,
// or the tenant's own custom profile of that name in its active version.
func Load(ctx context.Context, q Querier, tenant, name string) (*score.Profile, error) {
	if !IsCustom(name) {
		return score.LookupProfile(name)
	}
	var body []byte
	err := q.QueryRowContext(ctx, `SELECT body FROM pqr.custom_profile WHERE tenant_id = $1 AND name = $2 AND state = 'active'`,
		tenant, name).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("profileadmin: %s has no active version", name)
	}
	if err != nil {
		return nil, err
	}
	return score.LoadProfile(body)
}

// LoadRated returns the profile a stored rating names (name@version), with
// the hash it was rated under: a published one, or any version of a custom
// profile that has been active. Ratings recompute under it bit for bit.
func LoadRated(ctx context.Context, q Querier, nameAtVersion, hash string) (*score.Profile, error) {
	name, version, _ := strings.Cut(nameAtVersion, "@")
	if !IsCustom(name) {
		return score.LookupProfile(nameAtVersion)
	}
	var body []byte
	err := q.QueryRowContext(ctx, `SELECT body FROM pqr.custom_profile WHERE name = $1 AND version = $2 AND hash = $3
		AND state IN ('active', 'retired') AND activated_at IS NOT NULL`, name, version, hash).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("profileadmin: no version %s of %s with hash %s was ever active", version, name, hash)
	}
	if err != nil {
		return nil, err
	}
	return score.LoadProfile(body)
}

// Check runs both checks a profile must pass before activation: the rules
// (score.ValidateProfile) and the upgrade check through the engine.
func Check(c, base *score.Profile, tenant string, m score.Method) []score.Problem {
	return append(score.ValidateProfile(c, base, tenant), score.UpgradeCheck(c, m)...)
}

// Warnings reports whether problems hold any warning.
func Warnings(problems []score.Problem) bool {
	for _, p := range problems {
		if !p.Error {
			return true
		}
	}
	return false
}

var shortRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// Name is a custom profile's full name.
func Name(tenant, short string) (string, error) {
	if !shortRE.MatchString(short) {
		return "", errors.New("a profile's name is 1 to 40 lower-case letters, digits and hyphens")
	}
	return Prefix + tenant + "/" + short, nil
}

// Draft is what an owner saves: a base profile and the changed levels.
type Draft struct {
	Short   string // the name after custom/<tenant>/
	Base    string // a published profile, by name
	Body    []byte // the profile file, as edited; its name and version are set here
	Ack     bool   // the owner acknowledges the warnings
	Version string // set by Save
}

// Saved is the outcome of a save.
type Saved struct {
	ID       string
	Name     string
	Version  string
	State    string
	Problems []score.Problem
}

// KindPreview is the worker's preview of one version.
const KindPreview = "profile_preview"

// PreviewArgs names the version to preview.
type PreviewArgs struct {
	Tenant string `json:"tenant"`
	ID     string `json:"id"`
}

// Save validates a draft and stores it as the tenant's owner p: as a new
// version if the name's latest version has been active, else over the
// latest draft or ready version. A version with no errors, whose warnings
// (if any) the owner acknowledges, is ready, and its preview is queued.
func Save(ctx context.Context, tx *sql.Tx, p tenancy.Principal, d Draft, m score.Method) (*Saved, error) {
	if p.Role != tenancy.Owner || p.User == "" {
		return nil, errors.New("profileadmin: only an owner edits profiles")
	}
	name, err := Name(p.Tenant, d.Short)
	if err != nil {
		return nil, err
	}
	if IsCustom(d.Base) || score.Superseded[d.Base] != "" {
		return nil, errors.New("profileadmin: a custom profile starts from a published profile that is offered")
	}
	base, err := score.LookupProfile(d.Base)
	if err != nil {
		return nil, err
	}
	c, err := score.LoadProfile(withName(d.Body))
	if err != nil {
		return nil, err
	}
	// The latest version of this name decides whether this save makes a new one.
	var id, version, state string
	err = tx.QueryRowContext(ctx, `SELECT id::text, version, state FROM pqr.custom_profile WHERE tenant_id = $1 AND name = $2
		ORDER BY created_at DESC LIMIT 1 FOR UPDATE`, p.Tenant, name).Scan(&id, &version, &state)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		id, version = "", "1.0.0"
	case err != nil:
		return nil, err
	case state == "active" || state == "retired":
		id, version = "", nextVersion(version)
	}
	c.Name, c.Version = name, version
	ps := Check(c, base, p.Tenant, m)
	st := "draft"
	if Ready(ps) && (!Warnings(ps) || d.Ack) {
		st = "ready"
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	probs, _ := json.Marshal(problemsJSON(ps))
	var acked any
	if d.Ack && Warnings(ps) {
		acked = p.User
	}
	if id == "" {
		err = tx.QueryRowContext(ctx, `INSERT INTO pqr.custom_profile (tenant_id, name, version, base, body, hash, state, problems, acked_by, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id::text`,
			p.Tenant, name, version, base.Name+"@"+base.Version, body, c.Hash(), st, probs, acked, p.User).Scan(&id)
	} else {
		// The guard clears the preview and acknowledgement when the body changes;
		// the acknowledgement is set again here when the owner gave it.
		_, err = tx.ExecContext(ctx, `UPDATE pqr.custom_profile SET base = $2, body = $3, hash = $4, state = $5, problems = $6 WHERE id = $1`,
			id, base.Name+"@"+base.Version, body, c.Hash(), st, probs)
		if err == nil {
			_, err = tx.ExecContext(ctx, `UPDATE pqr.custom_profile SET acked_by = $2 WHERE id = $1`, id, acked)
		}
	}
	if err != nil {
		return nil, err
	}
	if st == "ready" {
		if _, err := jobq.Insert(ctx, tx, KindPreview, "preview:"+id+":"+c.Hash(), PreviewArgs{Tenant: p.Tenant, ID: id}, time.Time{}); err != nil {
			return nil, err
		}
	}
	if err := tenancy.Audit(ctx, tx, p, "profile.update", name+"@"+version,
		fmt.Sprintf("hash %s; %s; %d problems", c.Hash(), st, len(ps))); err != nil {
		return nil, err
	}
	return &Saved{ID: id, Name: name, Version: version, State: st, Problems: ps}, nil
}

// withName gives a body without a name or version placeholders, so that
// LoadProfile accepts it; Save sets both.
func withName(b []byte) []byte {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return b
	}
	if s, _ := m["profile"].(string); s == "" {
		m["profile"] = "draft"
	}
	if s, _ := m["version"].(string); s == "" {
		m["version"] = "0.0.0"
	}
	out, err := json.Marshal(m)
	if err != nil {
		return b
	}
	return out
}

func nextVersion(v string) string {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return "1.0.0"
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return "1.0.0"
	}
	return parts[0] + "." + strconv.Itoa(minor+1) + ".0"
}

// ProblemJSON is a problem as stored and shown.
type ProblemJSON struct {
	Error bool   `json:"error"`
	Rule  string `json:"rule"`
	Text  string `json:"text"`
}

func problemsJSON(ps []score.Problem) []ProblemJSON {
	out := make([]ProblemJSON, 0, len(ps))
	for _, p := range ps {
		out = append(out, ProblemJSON{p.Error, p.Rule, p.Text})
	}
	return out
}

// ErrNotApprovable says why a version cannot be approved now.
var ErrNotApprovable = errors.New("profileadmin: this version cannot be approved")

// Approve activates a ready, previewed version as owner p, who must not be
// its author. The tenant's ratings use it from then on: the version it
// replaces is retired, the tenant's profile names it, and every supplier is
// re-scored (KindRescoreTenant, ratings package), within hours.
func Approve(ctx context.Context, tx *sql.Tx, p tenancy.Principal, id string, rescore func(ctx context.Context, tx *sql.Tx, tenant string) error) (string, error) {
	if p.Role != tenancy.Owner || p.User == "" {
		return "", errors.New("profileadmin: only an owner approves profiles")
	}
	var name, version, state, author, hash string
	var preview []byte
	err := tx.QueryRowContext(ctx, `SELECT name, version, state, created_by::text, hash, preview FROM pqr.custom_profile
		WHERE id = $1 AND tenant_id = $2 FOR UPDATE`, id, p.Tenant).Scan(&name, &version, &state, &author, &hash, &preview)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: no such profile", ErrNotApprovable)
	}
	if err != nil {
		return "", err
	}
	switch {
	case state != "ready":
		return "", fmt.Errorf("%w: it is %s", ErrNotApprovable, state)
	case len(preview) == 0:
		return "", fmt.Errorf("%w: its preview has not run yet", ErrNotApprovable)
	case author == p.User:
		return "", fmt.Errorf("%w: a second owner approves, not the profile's author", ErrNotApprovable)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pqr.custom_profile SET state = 'retired', retired_at = now()
		WHERE tenant_id = $1 AND name = $2 AND state = 'active'`, p.Tenant, name); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pqr.custom_profile SET state = 'active', approved_by = $2, activated_at = now() WHERE id = $1`,
		id, p.User); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pqr.tenant SET profile = $2 WHERE id = $1`, p.Tenant, name); err != nil {
		return "", err
	}
	var pv Preview
	_ = json.Unmarshal(preview, &pv)
	if err := tenancy.Audit(ctx, tx, p, "profile.approve", name+"@"+version,
		fmt.Sprintf("hash %s; preview: %d suppliers, tau %.3f, mean change %+.2f, %d band changes", hash, pv.Suppliers, pv.Tau, pv.MeanDelta, pv.BandChanges)); err != nil {
		return "", err
	}
	if rescore != nil {
		if err := rescore(ctx, tx, p.Tenant); err != nil {
			return "", err
		}
	}
	return name + "@" + version, nil
}

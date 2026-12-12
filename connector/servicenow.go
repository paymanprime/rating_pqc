// Package connector keeps a buyer's third-party risk platform in step with
// our ratings (Stage 5 plan, "Risk-platform connector"; I-1): it reads the
// buyer's vendor list, matches vendors to the buyer's suppliers by domain,
// and writes each supplier's grade, triage class and open actions to the
// vendor's records. The first adapter is ServiceNow's Table API; tables and
// field names are configuration, confirmed per customer instance.
//
// The rules the plan sets, and the tests hold it to:
//
//   - Read the vendor list ordered by sys_id, advancing by the page size and
//     stopping at X-Total-Count, never at a short page: the instance applies
//     sysparm_limit before access controls.
//   - Match a vendor when its website's host is one of a supplier's domains
//     or under one; none or several go to a person.
//   - Write one score record per vendor and one issue per action, each
//     found by vendor and source first and then updated or created, so a
//     replay never duplicates; skip a rating older than the one applied.
//   - Retry 429 after Retry-After and 5xx with backoff; any other 4xx parks
//     the vendor for a person and the pass continues.
package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Vendor is one record in the buyer's platform.
type Vendor struct {
	ID, Name, Website string
}

// Rating is what we write for one supplier.
type Rating struct {
	Supplier string // our supplier ID
	Seq      int64  // the rating's computed_at in microseconds; a lower one than applied is stale
	Score    float64
	Band     string
	Triage   string
	Method   string
	Profile  string
	AsOf     time.Time
	Actions  []Action
}

// Action is an open or closed remediation action.
type Action struct {
	Key, Title string
	Open       bool
}

// Mapping names the buyer's tables and fields. Defaults suit a ServiceNow
// instance with Third-party Risk Management; each is checked against the
// customer's instance during onboarding, since custom fields differ.
type Mapping struct {
	VendorTable   string            `json:"vendor_table"`
	VendorQuery   string            `json:"vendor_query"`
	ScoreTable    string            `json:"score_table"`
	IssueTable    string            `json:"issue_table"`
	VendorRef     string            `json:"vendor_ref"`   // the field that points at the vendor
	SourceField   string            `json:"source_field"` // the field that names us
	ScoreFields   map[string]string `json:"score_fields"` // score, band, triage, method, as_of
	IssueKeyField string            `json:"issue_key_field"`
	// An issue's title and state fields, and the state's values (instances
	// often use a numbered choice list).
	IssueTitleField  string `json:"issue_title_field"`
	IssueStateField  string `json:"issue_state_field"`
	IssueOpenValue   string `json:"issue_open_value"`
	IssueClosedValue string `json:"issue_closed_value"`
}

// DefaultMapping is ServiceNow TPRM's: the third party in core_company, our
// score in the risk-intelligence score table, actions as issues.
func DefaultMapping() Mapping {
	return Mapping{
		VendorTable: "core_company", VendorQuery: "vendor=true",
		ScoreTable: "sn_vdr_risk_asmt_security_score", IssueTable: "sn_vdr_risk_asmt_issue",
		VendorRef: "vendor", SourceField: "source",
		ScoreFields:     map[string]string{"score": "score", "band": "rating", "triage": "u_pqr_triage", "method": "u_pqr_method", "as_of": "u_pqr_as_of"},
		IssueKeyField:   "u_pqr_key",
		IssueTitleField: "short_description", IssueStateField: "state", IssueOpenValue: "open", IssueClosedValue: "closed",
	}
}

// ScoreFieldNames are the score record's fields a mapping must name.
var ScoreFieldNames = []string{"score", "band", "triage", "method", "as_of"}

var (
	nameRE   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,79}$`)
	idRE     = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	keyRE    = regexp.MustCompile(`^[A-Za-z0-9-]{1,80}$`)
	sourceRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,40}$`)
	stateRE  = regexp.MustCompile(`^[A-Za-z0-9_ -]{1,40}$`)
	hostRE   = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]{1,5})?$`)
)

// Merge fills a partial mapping (as stored per connector) from the defaults.
func (m Mapping) Merge() Mapping {
	d := DefaultMapping()
	for _, p := range [][2]*string{{&m.VendorTable, &d.VendorTable}, {&m.VendorQuery, &d.VendorQuery}, {&m.ScoreTable, &d.ScoreTable},
		{&m.IssueTable, &d.IssueTable}, {&m.VendorRef, &d.VendorRef}, {&m.SourceField, &d.SourceField}, {&m.IssueKeyField, &d.IssueKeyField},
		{&m.IssueTitleField, &d.IssueTitleField}, {&m.IssueStateField, &d.IssueStateField}, {&m.IssueOpenValue, &d.IssueOpenValue},
		{&m.IssueClosedValue, &d.IssueClosedValue}} {
		if *p[0] == "" {
			*p[0] = *p[1]
		}
	}
	f := map[string]string{}
	for k, v := range d.ScoreFields {
		f[k] = v
	}
	for k, v := range m.ScoreFields {
		if v != "" {
			f[k] = v
		}
	}
	m.ScoreFields = f
	return m
}

// Validate refuses a mapping whose names could not be ServiceNow's, or that
// could change the meaning of the encoded queries the connector builds.
func (m Mapping) Validate() error {
	for _, v := range []string{m.IssueOpenValue, m.IssueClosedValue} {
		if !stateRE.MatchString(v) {
			return fmt.Errorf("connector: %q is not a state value", v)
		}
	}
	for _, n := range []string{m.VendorTable, m.ScoreTable, m.IssueTable, m.VendorRef, m.SourceField, m.IssueKeyField, m.IssueTitleField, m.IssueStateField} {
		if !nameRE.MatchString(n) {
			return fmt.Errorf("connector: %q is not a table or field name", n)
		}
	}
	for _, k := range ScoreFieldNames {
		if !nameRE.MatchString(m.ScoreFields[k]) {
			return fmt.Errorf("connector: score field %s: %q is not a field name", k, m.ScoreFields[k])
		}
	}
	if len(m.VendorQuery) > 500 || strings.ContainsAny(m.VendorQuery, "\x00\r\n") || strings.Contains(m.VendorQuery, "^NQ") ||
		strings.Contains(strings.ToUpper(m.VendorQuery), "ORDERBY") {
		return errors.New("connector: the vendor query is one encoded query, without ^NQ or ORDERBY, under 500 characters")
	}
	return nil
}

// ValidBase reports whether a URL can be an instance's base: https, a host
// name, no path.
func ValidBase(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil || u.Fragment != "" ||
		strings.ToLower(u.Host) != u.Host || !hostRE.MatchString(u.Host) || len(base) > 200 {
		return errors.New("connector: the instance address is https://host, such as https://example.service-now.com")
	}
	return nil
}

// Authorizer adds credentials to a request.
type Authorizer interface {
	Authorize(ctx context.Context, r *http.Request) error
}

// AuthFunc is an Authorizer.
type AuthFunc func(context.Context, *http.Request) error

func (f AuthFunc) Authorize(ctx context.Context, r *http.Request) error { return f(ctx, r) }

// Client talks to a ServiceNow instance.
type Client struct {
	Base     string // https://instance.service-now.com
	HTTP     *http.Client
	Auth     Authorizer
	Map      Mapping
	Source   string // value of SourceField on our records
	PageSize int
	MaxTries int
	Sleep    func(time.Duration) // tests count instead of sleeping
	Now      func() time.Time
	Calls    int
	Parked   map[string]error // vendors with a permanent error, skipped until a person clears them
	// Total is the platform's own count of vendors (X-Total-Count) from the
	// last Vendors call: what the instance holds, before access controls.
	Total int

	// Pacing: where the instance sends X-RateLimit-Limit (an hourly limit),
	// calls are spread so that a pass uses at most half of it.
	minGap time.Duration
	last   time.Time
}

// ErrPermanent marks an error that retrying will not fix: the vendor is
// parked for a person.
var ErrPermanent = errors.New("permanent error")

const maxBody = 32 << 20

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) sleep(d time.Duration) {
	if c.Sleep != nil {
		c.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, body any, out any) (http.Header, error) {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	tries := c.MaxTries
	if tries <= 0 {
		tries = 5
	}
	backoff := 500 * time.Millisecond
	for try := 1; ; try++ {
		if c.minGap > 0 && !c.last.IsZero() {
			if wait := c.minGap - c.now().Sub(c.last); wait > 0 {
				c.sleep(wait)
			}
		}
		c.last = c.now()
		u := c.Base + path
		if len(q) > 0 {
			u += "?" + q.Encode()
		}
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.Auth != nil {
			if err := c.Auth.Authorize(ctx, req); err != nil {
				return nil, err
			}
		}
		c.Calls++
		resp, err := c.HTTP.Do(req)
		if err == nil {
			c.pace(resp.Header)
		}
		if err == nil && resp.StatusCode < 300 {
			defer resp.Body.Close()
			if out != nil {
				if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out); err != nil {
					return nil, fmt.Errorf("%s %s: %w", method, path, err)
				}
			}
			return resp.Header, nil
		}
		wait := backoff
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			switch {
			case resp.StatusCode == http.StatusTooManyRequests:
				if s, e := strconv.Atoi(resp.Header.Get("Retry-After")); e == nil && s >= 0 && s <= 3600 {
					wait = time.Duration(s) * time.Second // the platform says how long
				}
			case resp.StatusCode >= 500:
			case resp.StatusCode == http.StatusUnauthorized:
				// The token may have expired between fetching and using it:
				// one fresh token; then it is the credentials, and the pass
				// stops (no vendor is to blame).
				if r, ok := c.Auth.(interface{ Reset() }); ok && try == 1 {
					r.Reset()
					continue
				}
				return nil, fmt.Errorf("%s %s: HTTP 401: the instance refused the connector's credentials", method, path)
			default:
				return nil, fmt.Errorf("%w: %s %s: HTTP %d", ErrPermanent, method, path, resp.StatusCode)
			}
			err = fmt.Errorf("%s %s: HTTP %d", method, path, resp.StatusCode)
		}
		if try >= tries {
			return nil, err
		}
		c.sleep(wait)
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// pace reads the instance's hourly limit, where it sends one.
func (c *Client) pace(h http.Header) {
	if n, err := strconv.Atoi(h.Get("X-RateLimit-Limit")); err == nil && n > 0 {
		c.minGap = 2 * time.Hour / time.Duration(n)
	}
}

// Vendors reads the whole vendor list. ServiceNow applies sysparm_limit
// before access controls, so a page can come back short while more remain:
// the loop advances by the page size and stops at X-Total-Count, never at a
// short page. ORDERBYsys_id keeps pages stable.
func (c *Client) Vendors(ctx context.Context) ([]Vendor, error) {
	size := c.PageSize
	if size <= 0 {
		size = 100
	}
	var out []Vendor
	seen := map[string]bool{}
	for off := 0; ; off += size {
		q := url.Values{"sysparm_query": {c.Map.VendorQuery + "^ORDERBYsys_id"}, "sysparm_fields": {"sys_id,name,website"},
			"sysparm_limit": {strconv.Itoa(size)}, "sysparm_offset": {strconv.Itoa(off)}, "sysparm_exclude_reference_link": {"true"}}
		var page struct {
			Result []struct {
				SysID   string `json:"sys_id"`
				Name    string `json:"name"`
				Website string `json:"website"`
			} `json:"result"`
		}
		h, err := c.do(ctx, http.MethodGet, "/api/now/table/"+c.Map.VendorTable, q, nil, &page)
		if err != nil {
			return nil, err
		}
		for _, r := range page.Result {
			if !idRE.MatchString(r.SysID) {
				return nil, fmt.Errorf("connector: vendor record with sys_id %q", r.SysID)
			}
			if seen[r.SysID] {
				continue // a record that moved between pages while reading
			}
			seen[r.SysID] = true
			out = append(out, Vendor{ID: r.SysID, Name: trim(r.Name, 300), Website: trim(r.Website, 600)})
		}
		total, err := strconv.Atoi(h.Get("X-Total-Count"))
		if err != nil || total < 0 {
			return nil, errors.New("connector: no X-Total-Count header")
		}
		c.Total = total
		if off+size >= total {
			return out, nil
		}
		if off > 1_000_000 {
			return nil, errors.New("connector: more than a million vendors")
		}
	}
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

type record struct {
	SysID string `json:"sys_id"`
}

// find returns the sys_id of our record for a vendor (and issue key), or "".
func (c *Client) find(ctx context.Context, table, vendor, key string) (string, error) {
	if !idRE.MatchString(vendor) || (key != "" && !keyRE.MatchString(key)) || !sourceRE.MatchString(c.Source) {
		return "", fmt.Errorf("%w: vendor %q or key %q cannot go in a query", ErrPermanent, vendor, key)
	}
	q := c.Map.VendorRef + "=" + vendor + "^" + c.Map.SourceField + "=" + c.Source
	if key != "" {
		q += "^" + c.Map.IssueKeyField + "=" + key
	}
	var res struct {
		Result []record `json:"result"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/api/now/table/"+table, url.Values{"sysparm_query": {q}, "sysparm_fields": {"sys_id"}, "sysparm_limit": {"2"}}, nil, &res); err != nil {
		return "", err
	}
	if len(res.Result) > 1 {
		return "", fmt.Errorf("%w: two records for %s in %s", ErrPermanent, vendor, table)
	}
	if len(res.Result) == 1 {
		if !idRE.MatchString(res.Result[0].SysID) {
			return "", fmt.Errorf("%w: record with sys_id %q", ErrPermanent, res.Result[0].SysID)
		}
		return res.Result[0].SysID, nil
	}
	return "", nil
}

// upsert writes fields to our one record in table for vendor: PATCH if it
// exists, POST if not. A replayed delivery finds the record and patches it,
// so the platform never holds two of ours for one vendor.
func (c *Client) upsert(ctx context.Context, table, vendor, key string, fields map[string]any) error {
	id, err := c.find(ctx, table, vendor, key)
	if err != nil {
		return err
	}
	fields[c.Map.VendorRef], fields[c.Map.SourceField] = vendor, c.Source
	if key != "" {
		fields[c.Map.IssueKeyField] = key
	}
	if id != "" {
		_, err = c.do(ctx, http.MethodPatch, "/api/now/table/"+table+"/"+id, nil, fields, nil)
	} else {
		_, err = c.do(ctx, http.MethodPost, "/api/now/table/"+table, nil, fields, nil)
	}
	return err
}

// Apply writes one rating to a vendor. Every value that goes into a query is
// checked first, so a bad one makes no call at all.
func (c *Client) Apply(ctx context.Context, vendor string, r Rating) error {
	if !idRE.MatchString(vendor) || !sourceRE.MatchString(c.Source) {
		return fmt.Errorf("%w: vendor %q or source %q cannot go in a query", ErrPermanent, vendor, c.Source)
	}
	for _, a := range r.Actions {
		if !keyRE.MatchString(a.Key) {
			return fmt.Errorf("%w: action key %q cannot go in a query", ErrPermanent, a.Key)
		}
	}
	f := c.Map.ScoreFields
	if err := c.upsert(ctx, c.Map.ScoreTable, vendor, "", map[string]any{
		f["score"]: fmt.Sprintf("%.1f", r.Score), f["band"]: r.Band, f["triage"]: r.Triage,
		f["method"]: r.Method + " / " + r.Profile, f["as_of"]: r.AsOf.UTC().Format("2006-01-02 15:04:05")}); err != nil {
		return err
	}
	for _, a := range r.Actions {
		fields := map[string]any{c.Map.IssueStateField: c.Map.IssueOpenValue}
		if !a.Open {
			fields[c.Map.IssueStateField] = c.Map.IssueClosedValue
		}
		if a.Title != "" { // a closing write keeps the title
			fields[c.Map.IssueTitleField] = trim(a.Title, 160)
		}
		if err := c.upsert(ctx, c.Map.IssueTable, vendor, a.Key, fields); err != nil {
			return err
		}
	}
	return nil
}

// Match pairs vendors with suppliers. A vendor matches a supplier when the
// host of its website is one of the supplier's registrable domains or under
// one. A vendor that matches no supplier, or more than one, goes to a person.
func Match(vendors []Vendor, supplierDomains map[string][]string) (map[string]string, []Vendor) {
	byVendor := map[string]string{}
	var review []Vendor
	ids := make([]string, 0, len(supplierDomains))
	for id := range supplierDomains {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, v := range vendors {
		host := Host(v.Website)
		var hits []string
		for _, id := range ids {
			for _, d := range supplierDomains[id] {
				d = strings.TrimSuffix(strings.ToLower(d), ".")
				if host != "" && d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
					hits = append(hits, id)
					break
				}
			}
		}
		if len(hits) == 1 {
			byVendor[v.ID] = hits[0]
		} else {
			review = append(review, v)
		}
	}
	return byVendor, review
}

// Host is a website's host name, lower case, without a trailing dot; "" if
// there is none.
func Host(website string) string {
	w := strings.TrimSpace(website)
	if w == "" {
		return ""
	}
	if !strings.Contains(w, "://") {
		w = "https://" + w
	}
	u, err := url.Parse(w)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// Sync is one pass in memory: read vendors, match, and apply each supplier's
// latest rating, skipping any whose sequence the vendor already has. A
// permanent error on one vendor parks it; the pass continues. (The worker's
// pass, Jobs.sync, does the same with its state in the database.)
func (c *Client) Sync(ctx context.Context, supplierDomains map[string][]string, latest map[string]Rating, applied map[string]int64) (review []Vendor, dead map[string]error, err error) {
	vendors, err := c.Vendors(ctx)
	if err != nil {
		return nil, nil, err
	}
	pairs, review := Match(vendors, supplierDomains)
	dead = map[string]error{}
	vids := make([]string, 0, len(pairs))
	for v := range pairs {
		vids = append(vids, v)
	}
	sort.Strings(vids)
	for _, v := range vids {
		r, ok := latest[pairs[v]]
		if !ok || r.Seq <= applied[v] || c.Parked[v] != nil {
			continue
		}
		if err := c.Apply(ctx, v, r); err != nil {
			if errors.Is(err, ErrPermanent) {
				dead[v] = err
				if c.Parked == nil {
					c.Parked = map[string]error{}
				}
				c.Parked[v] = err
				continue
			}
			return review, dead, err // transient and out of retries: stop; the next pass resumes
		}
		applied[v] = r.Seq
	}
	return review, dead, nil
}

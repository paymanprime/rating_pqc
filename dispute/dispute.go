// Package dispute runs the dispute workflow and its service-level clocks.
// Business days are Monday to Friday in US Eastern time, less US federal
// holidays as observed (a Saturday holiday on the Friday before, a Sunday one
// on the Monday after).
package dispute

import (
	"errors"
	"fmt"
	"time"
)

var Eastern, _ = time.LoadLocation("America/New_York")

func nth(y int, m time.Month, wd time.Weekday, n int) time.Time { // n-th weekday of a month; n<0: last
	if n > 0 {
		t := time.Date(y, m, 1, 0, 0, 0, 0, Eastern)
		for t.Weekday() != wd {
			t = t.AddDate(0, 0, 1)
		}
		return t.AddDate(0, 0, 7*(n-1))
	}
	t := time.Date(y, m+1, 0, 0, 0, 0, 0, Eastern)
	for t.Weekday() != wd {
		t = t.AddDate(0, 0, -1)
	}
	return t
}

func observed(t time.Time) time.Time {
	switch t.Weekday() {
	case time.Saturday:
		return t.AddDate(0, 0, -1)
	case time.Sunday:
		return t.AddDate(0, 0, 1)
	}
	return t
}

// Holidays returns the observed US federal holidays falling in year y,
// including the next New Year's Day when it is observed on 31 December.
func Holidays(y int) map[string]bool {
	fixed := func(m time.Month, d int) time.Time { return observed(time.Date(y, m, d, 0, 0, 0, 0, Eastern)) }
	hs := []time.Time{
		fixed(time.January, 1), nth(y, time.January, time.Monday, 3), nth(y, time.February, time.Monday, 3),
		nth(y, time.May, time.Monday, -1), fixed(time.June, 19), fixed(time.July, 4), nth(y, time.September, time.Monday, 1),
		nth(y, time.October, time.Monday, 2), fixed(time.November, 11), nth(y, time.November, time.Thursday, 4),
		fixed(time.December, 25), observed(time.Date(y+1, time.January, 1, 0, 0, 0, 0, Eastern)),
	}
	out := map[string]bool{}
	for _, h := range hs {
		if h.Year() == y {
			out[h.Format("2006-01-02")] = true
		}
	}
	return out
}

func BusinessDay(t time.Time) bool {
	t = t.In(Eastern)
	if t.Weekday() == time.Saturday || t.Weekday() == time.Sunday {
		return false
	}
	return !Holidays(t.Year())[t.Format("2006-01-02")]
}

// AddBusinessDays moves n business days forward, keeping the time of day. A
// start outside business days counts from 09:00 on the next business day.
func AddBusinessDays(t time.Time, n int) time.Time {
	t = t.In(Eastern)
	if !BusinessDay(t) {
		for !BusinessDay(t) {
			t = t.AddDate(0, 0, 1)
		}
		t = time.Date(t.Year(), t.Month(), t.Day(), 9, 0, 0, 0, Eastern)
	}
	for n > 0 {
		t = t.AddDate(0, 0, 1)
		if BusinessDay(t) {
			n--
		}
	}
	return t
}

type State string

const (
	Open         State = "open"
	Acknowledged State = "acknowledged"
	Remeasured   State = "remeasured"
	Decided      State = "decided"
	Corrected    State = "corrected"
	Closed       State = "closed"
)

type Dispute struct {
	ID          string
	Observation bool // about something we measured; then a re-measurement is due
	State       State
	Opened      time.Time
	Acked       time.Time
	Remeasured  time.Time
	Decided     time.Time
	Outcome     string // upheld, partly upheld, rejected
}

var next = map[State][]State{
	Open: {Acknowledged}, Acknowledged: {Remeasured, Decided}, Remeasured: {Decided},
	Decided: {Corrected, Closed}, Corrected: {Closed},
}

// Move applies one transition, refusing ones the workflow does not allow.
func (d *Dispute) Move(to State, at time.Time, outcome string) error {
	ok := false
	for _, s := range next[d.State] {
		ok = ok || s == to
	}
	if !ok || (to == Decided && d.Observation && d.State != Remeasured) {
		return fmt.Errorf("dispute %s: %s to %s not allowed", d.ID, d.State, to)
	}
	switch to {
	case Acknowledged:
		d.Acked = at
	case Remeasured:
		d.Remeasured = at
	case Decided:
		if outcome != "upheld" && outcome != "partly upheld" && outcome != "rejected" {
			return errors.New("decision needs an outcome")
		}
		d.Decided, d.Outcome = at, outcome
	case Corrected:
		if d.Outcome == "rejected" {
			return errors.New("nothing to correct after a rejection")
		}
	case Closed:
		if d.State == Decided && d.Outcome != "rejected" {
			return errors.New("an upheld dispute must be corrected before it closes")
		}
	}
	d.State = to
	return nil
}

// Due gives each clock's deadline.
func (d *Dispute) Due() (ack, remeasure, decide time.Time) {
	ack = AddBusinessDays(d.Opened, 2)
	if !d.Acked.IsZero() {
		remeasure = d.Acked.Add(24 * time.Hour)
	}
	decide = AddBusinessDays(d.Opened, 10)
	return
}

// Late lists the clocks that have run out at now.
func (d *Dispute) Late(now time.Time) []string {
	ack, rem, dec := d.Due()
	var out []string
	if d.Acked.IsZero() && now.After(ack) || !d.Acked.IsZero() && d.Acked.After(ack) {
		out = append(out, "acknowledgement")
	}
	if d.Observation && !rem.IsZero() && (d.Remeasured.IsZero() && now.After(rem) || !d.Remeasured.IsZero() && d.Remeasured.After(rem)) {
		out = append(out, "re-measurement")
	}
	if d.Decided.IsZero() && now.After(dec) || !d.Decided.IsZero() && d.Decided.After(dec) {
		out = append(out, "decision")
	}
	return out
}

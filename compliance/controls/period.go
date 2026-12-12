package controls

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// Type II period coverage (Stage 6 plan, "SOC 2 Type II"; S-1, X-07). A Type I report says the controls were designed
// well on one date; a Type II report says they operated through a window.
// The auditor samples from each control's population in the window, so
// every member of every population needs its evidence. Coverage lists the
// populations and every hole in them before the auditor finds one.

// Instance is one occurrence of a periodic control: a daily platform test,
// a weekly scan, a quarterly review. OK is false for a failed test.
type Instance struct {
	Control string
	At      time.Time
	OK      bool
}

// Event is one member of an event control's population (a hire, a leaver,
// an access grant, a terminated tenant, a method change) and the date its
// evidence shows the control acted.
type Event struct {
	Control string
	ID      string
	At      time.Time
	Done    time.Time // zero if there is no evidence
}

type Finding struct {
	Control string
	Kind    string // gap, exception, late, unscheduled
	Text    string
}

func (f Finding) String() string { return f.Control + " " + f.Kind + ": " + f.Text }

// Slots are the periods a control must show an instance in. A period counts
// when it ends inside the window and at least half of it lies inside: a
// quarterly review in a window that starts on 1 September owes the fourth
// quarter, not the one-month tail of the third.
func Slots(freq string, from, to time.Time) [][2]time.Time {
	var out [][2]time.Time
	end := to.AddDate(0, 0, 1)    // the window includes its last day
	add := func(a, b time.Time) { // the period [a, b)
		s := a
		if s.Before(from) {
			s = from
		}
		if !b.After(end) && b.Sub(s)*2 >= b.Sub(a) {
			out = append(out, [2]time.Time{s, b})
		}
	}
	switch freq {
	case "continuous":
		for d := from; d.Before(end); d = d.AddDate(0, 0, 1) {
			out = append(out, [2]time.Time{d, d.AddDate(0, 0, 1)})
		}
	case "weekly":
		for d := from; d.Before(end); d = d.AddDate(0, 0, 7) {
			add(d, d.AddDate(0, 0, 7))
		}
	case "yearly": // owes one instance inside the window, whatever its length
		out = append(out, [2]time.Time{from, end})
	case "quarterly", "semiannual":
		months := map[string]int{"quarterly": 3, "semiannual": 6}[freq]
		y := from.Year()
		for d := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC); d.Before(end); d = d.AddDate(0, months, 0) {
			if b := d.AddDate(0, months, 0); b.After(from) {
				add(d, b)
			}
		}
	}
	return out
}

// BusinessDaysAfter is the date n business days after t, skipping weekends and holidays.
func BusinessDaysAfter(t time.Time, n int, holidays map[string]bool) time.Time {
	d := t
	for n > 0 {
		d = d.AddDate(0, 0, 1)
		if d.Weekday() != time.Saturday && d.Weekday() != time.Sunday && !holidays[d.Format(time.DateOnly)] {
			n--
		}
	}
	return d
}

// Coverage checks the window [from, to] (both dates inclusive).
func Coverage(m []Control, from, to time.Time, inst []Instance, ev []Event, holidays map[string]bool) (map[string]int, []Finding) {
	pop := map[string]int{}
	var fs []Finding
	byControl := map[string][]Instance{}
	for _, i := range inst {
		byControl[i.Control] = append(byControl[i.Control], i)
	}
	end := to.AddDate(0, 0, 1)
	for _, c := range m {
		if c.Frequency == "event" {
			continue
		}
		slots := Slots(c.Frequency, from, to)
		pop[c.ID] = len(slots) // a yearly control done before the window cannot be tested as operating in it
		var gapDays []string
		for _, s := range slots {
			found, failed := false, false
			for _, i := range byControl[c.ID] {
				if !i.At.Before(s[0]) && i.At.Before(s[1]) {
					if i.OK {
						found = true
					} else {
						failed = true
					}
				}
			}
			switch {
			case !found && c.Frequency == "yearly":
				fs = append(fs, Finding{c.ID, "unscheduled", "no instance inside the window: schedule one before " + to.Format(time.DateOnly)})
			case !found && failed:
				fs = append(fs, Finding{c.ID, "exception", fmt.Sprintf("failed with no passing record in %s to %s", s[0].Format(time.DateOnly), s[1].AddDate(0, 0, -1).Format(time.DateOnly))})
			case !found && c.Frequency == "continuous":
				gapDays = append(gapDays, s[0].Format("Jan 2"))
			case !found:
				fs = append(fs, Finding{c.ID, "gap", fmt.Sprintf("no instance in %s to %s", s[0].Format(time.DateOnly), s[1].AddDate(0, 0, -1).Format(time.DateOnly))})
			}
		}
		if len(gapDays) > 0 {
			fs = append(fs, Finding{c.ID, "gap", fmt.Sprintf("no record on %d days (%s ... %s)", len(gapDays), gapDays[0], gapDays[len(gapDays)-1])})
		}
	}
	sla := map[string]string{}
	for _, c := range m {
		sla[c.ID] = c.SLA
	}
	for _, e := range ev {
		if e.At.Before(from) || !e.At.Before(end) {
			continue
		}
		pop[e.Control]++
		if e.Done.IsZero() {
			fs = append(fs, Finding{e.Control, "gap", e.ID + ": no evidence"})
			continue
		}
		var due time.Time
		var ok bool
		switch sla[e.Control] {
		case "before":
			due, ok = e.At, !e.Done.After(e.At)
		case "1bd":
			due = BusinessDaysAfter(e.At, 1, holidays)
			ok = !e.Done.After(due)
		case "30d":
			due = e.At.AddDate(0, 0, 30)
			ok = !e.Done.After(due)
		case "30d-ahead":
			due = e.At.AddDate(0, 0, -30)
			ok = !e.Done.After(due)
		default:
			fs = append(fs, Finding{e.Control, "gap", "event control without an SLA"})
			continue
		}
		if !ok {
			fs = append(fs, Finding{e.Control, "late", fmt.Sprintf("%s: done %s, due by %s", e.ID, e.Done.Format(time.DateOnly), due.Format(time.DateOnly))})
		}
	}
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Control < fs[j].Control })
	return pop, fs
}

// SampleRange is the range of samples auditors commonly draw for a
// frequency; the AICPA sets no fixed sizes, and a short window or a small
// population means fewer.
var SampleRange = map[string][2]int{"continuous": {25, 30}, "weekly": {15, 20}, "monthly": {5, 7}, "quarterly": {2, 4}, "semiannual": {1, 2}, "yearly": {1, 1}}

// Instances and Events are the compliance platform's export for a window,
// as the admin command reads them: JSON lists of {control, at, ok} and
// {control, id, at, done}.
func LoadInstances(b []byte) ([]Instance, error) {
	var raw []struct {
		Control string    `json:"control"`
		At      time.Time `json:"at"`
		OK      *bool     `json:"ok"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]Instance, len(raw))
	for i, r := range raw {
		out[i] = Instance{Control: r.Control, At: r.At, OK: r.OK == nil || *r.OK}
	}
	return out, nil
}

func LoadEvents(b []byte) ([]Event, error) {
	var raw []struct {
		Control string     `json:"control"`
		ID      string     `json:"id"`
		At      time.Time  `json:"at"`
		Done    *time.Time `json:"done"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]Event, len(raw))
	for i, r := range raw {
		out[i] = Event{Control: r.Control, ID: r.ID, At: r.At}
		if r.Done != nil {
			out[i].Done = *r.Done
		}
	}
	return out, nil
}

// LoadHolidays reads a list of dates (YYYY-MM-DD): the federal holidays a
// leaver's one business day skips.
func LoadHolidays(b []byte) (map[string]bool, error) {
	var ds []string
	if err := json.Unmarshal(b, &ds); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, d := range ds {
		if _, err := time.Parse(time.DateOnly, d); err != nil {
			return nil, fmt.Errorf("holiday %q: %w", d, err)
		}
		out[d] = true
	}
	return out, nil
}

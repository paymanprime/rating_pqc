package controls

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

var (
	from = time.Date(2027, 9, 1, 0, 0, 0, 0, time.UTC)
	to   = time.Date(2027, 12, 31, 0, 0, 0, 0, time.UTC)
	// US federal holidays in the window; 24 and 31 December are the observed
	// Christmas and New Year's days, both falling on Saturdays.
	holidays = map[string]bool{"2027-09-06": true, "2027-10-11": true, "2027-11-11": true, "2027-11-25": true, "2027-12-24": true, "2027-12-31": true}
)

func day(m time.Month, d int) time.Time { return time.Date(2027, m, d, 10, 0, 0, 0, time.UTC) }

// plan is the evidence the Stage 6 calendar produces if everything runs as scheduled.
func plan(m []Control) ([]Instance, []Event) {
	var in []Instance
	var ev []Event
	yearly := map[string]time.Time{"SOC-01": day(10, 4), "SOC-03": day(9, 15), "SOC-05": day(10, 4), "SOC-06": day(9, 20), "SOC-08": day(10, 18),
		"SOC-20": day(11, 1), "SOC-25": day(11, 9), "SOC-29": day(11, 15), "SOC-30": day(11, 22), "SOC-39": day(12, 6)}
	for _, c := range m {
		switch c.Frequency {
		case "continuous":
			for d := from; !d.After(to); d = d.AddDate(0, 0, 1) {
				in = append(in, Instance{c.ID, d.Add(6 * time.Hour), true})
			}
		case "weekly": // Mondays
			for d := from; !d.After(to); d = d.AddDate(0, 0, 1) {
				if d.Weekday() == time.Monday {
					in = append(in, Instance{c.ID, d.Add(9 * time.Hour), true})
				}
			}
		case "quarterly":
			in = append(in, Instance{c.ID, day(9, 22), true}, Instance{c.ID, day(12, 8), true})
		case "semiannual":
			in = append(in, Instance{c.ID, day(11, 17), true})
		case "yearly":
			in = append(in, Instance{c.ID, yearly[c.ID], true})
		}
	}
	for i := 0; i < 6; i++ { // hires: check before access; grants by ticket
		h := day(time.Month(9+i%4), 6+i*3)
		ev = append(ev, Event{"SOC-04", fmt.Sprint("hire-", i), h, h.AddDate(0, 0, -5)}, Event{"SOC-13", fmt.Sprint("grant-", i), h, h.Add(-time.Hour)})
	}
	ev = append(ev, Event{"SOC-15", "leaver-1", day(10, 29), day(11, 1)}, // Friday -> Monday
		Event{"SOC-15", "leaver-2", day(11, 24), day(11, 26)}, // Wednesday -> Friday, Thanksgiving skipped
		Event{"SOC-21", "tenant-term-1", day(10, 15), day(11, 2)},
		Event{"SOC-38", "method-1.2", day(12, 1), day(10, 29)})
	return in, ev
}

func TestTypeIIPlanIsClean(t *testing.T) {
	b, _ := os.ReadFile("matrix.json")
	m, err := Load(b)
	if err != nil {
		t.Fatal(err)
	}
	in, ev := plan(m)
	pop, fs := Coverage(m, from, to, in, ev, holidays)
	if len(fs) != 0 {
		t.Fatalf("the planned calendar has findings: %v", fs)
	}
	byFreq := map[string]string{}
	for _, c := range m {
		if _, ok := byFreq[c.Frequency]; !ok {
			byFreq[c.Frequency] = fmt.Sprintf("%s population %d", c.ID, pop[c.ID])
		}
	}
	t.Logf("window %s to %s, %d controls, populations: %v", from.Format(time.DateOnly), to.Format(time.DateOnly), len(m), byFreq)
	for f, s := range map[string]int{"continuous": 122, "weekly": 17, "quarterly": 1, "semiannual": 1, "yearly": 1} {
		if n := len(Slots(f, from, to)); n != s {
			t.Errorf("%s: %d periods, want %d", f, n, s)
		}
	}
}

func TestTypeIIFindsHoles(t *testing.T) {
	b, _ := os.ReadFile("matrix.json")
	m, _ := Load(b)
	in, ev := plan(m)
	var faulty []Instance
	for _, i := range in {
		switch {
		case i.Control == "SOC-33" && i.At.Month() == 11 && i.At.Day() >= 12 && i.At.Day() <= 14:
			continue // compliance platform outage: three days without a record
		case i.Control == "SOC-22" && i.At.Month() == 11 && i.At.Day() == 22:
			continue // Thanksgiving week's scan skipped
		case i.Control == "SOC-14" && i.At.Month() == 12:
			i.At = day(8, 25) // access review done in August, outside the window
		case i.Control == "SOC-25":
			i.At = day(7, 12) // tabletop exercise done before the window
		case i.Control == "SOC-17" && i.At.Month() == 10 && i.At.Day() == 5:
			i.OK = false // hybrid check failed for a day and was fixed the next
		}
		faulty = append(faulty, i)
	}
	ev = append(ev, Event{"SOC-15", "leaver-3", day(12, 23), day(12, 28)}, // Thursday; due Monday the 27th
		Event{"SOC-38", "profile-nist-1.1", day(11, 30), day(11, 9)},
		Event{"SOC-13", "grant-7", day(10, 20), time.Time{}})
	_, fs := Coverage(m, from, to, faulty, ev, holidays)
	var got []string
	for _, f := range fs {
		got = append(got, f.String())
		t.Log(f)
	}
	for _, want := range []string{"SOC-33 gap: no record on 3 days", "SOC-22 gap", "SOC-14 gap", "SOC-25 unscheduled", "SOC-17 exception",
		"SOC-15 late: leaver-3", "SOC-38 late: profile-nist-1.1", "SOC-13 gap: grant-7"} {
		if !strings.Contains(strings.Join(got, "\n"), want) {
			t.Errorf("missing finding %q", want)
		}
	}
	if len(fs) != 8 {
		t.Errorf("%d findings, want 8", len(fs))
	}
}

// The compliance platform's export, as the admin command reads it.
func TestLoadExports(t *testing.T) {
	in, err := LoadInstances([]byte(`[{"control":"SOC-07","at":"2027-09-01T06:00:00Z"},{"control":"SOC-17","at":"2027-10-05T06:00:00Z","ok":false}]`))
	if err != nil || len(in) != 2 || !in[0].OK || in[1].OK {
		t.Errorf("instances: %+v %v", in, err)
	}
	ev, err := LoadEvents([]byte(`[{"control":"SOC-15","id":"leaver-1","at":"2027-10-29T10:00:00Z","done":"2027-11-01T09:00:00Z"},{"control":"SOC-13","id":"grant-7","at":"2027-10-20T10:00:00Z"}]`))
	if err != nil || len(ev) != 2 || ev[0].Done.IsZero() || !ev[1].Done.IsZero() {
		t.Errorf("events: %+v %v", ev, err)
	}
	h, err := LoadHolidays([]byte(`["2027-12-24","2027-12-31"]`))
	if err != nil || !h["2027-12-24"] {
		t.Errorf("holidays: %v %v", h, err)
	}
	if _, err := LoadHolidays([]byte(`["24 December"]`)); err == nil {
		t.Error("a holiday that is not a date")
	}
	m, _ := Matrix()
	m[0].SLA = "1bd"
	if p := Check(m); len(p) == 0 {
		t.Error("a periodic control with a deadline passed the check")
	}
}

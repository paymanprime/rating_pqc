package app

import (
	"testing"
	"time"
)

func TestSendTimeAcrossClockChanges(t *testing.T) {
	for _, c := range []struct{ day, zone string }{
		{"2027-03-14", "America/New_York"}, // clocks go forward at 02:00
		{"2027-11-07", "America/New_York"}, // and back
		{"2027-03-28", "Europe/London"},
		{"2027-10-31", "Europe/Berlin"},
		{"2027-01-19", "Asia/Kolkata"},
	} {
		at, err := SendTime(c.day, c.zone)
		if err != nil {
			t.Fatal(err)
		}
		loc, _ := time.LoadLocation(c.zone)
		if l := at.In(loc); l.Hour() != 9 || l.Minute() != 0 || l.Format("2006-01-02") != c.day {
			t.Errorf("%s %s: %v", c.day, c.zone, l)
		}
	}
	if _, err := SendTime("2027-01-19", "Mars/Olympus"); err == nil {
		t.Error("an unknown zone was accepted")
	}
}

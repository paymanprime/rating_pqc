package dispute

import (
	"testing"
	"time"
)

func et(s string) time.Time { t, _ := time.ParseInLocation("2006-01-02 15:04", s, Eastern); return t }

func TestHolidays2027(t *testing.T) {
	want := []string{"2027-01-01", "2027-01-18", "2027-02-15", "2027-05-31", "2027-06-18", "2027-07-05",
		"2027-09-06", "2027-10-11", "2027-11-11", "2027-11-25", "2027-12-24", "2027-12-31"}
	h := Holidays(2027)
	if len(h) != len(want) {
		t.Errorf("%d holidays: %v", len(h), h)
	}
	for _, d := range want {
		if !h[d] {
			t.Errorf("%s missing", d)
		}
	}
}

func TestClocks(t *testing.T) {
	// Opened late on Friday 12 February; Monday 15 February is Washington's Birthday.
	d := &Dispute{ID: "d1", Observation: true, State: Open, Opened: et("2027-02-12 16:00")}
	ack, _, dec := d.Due()
	if !ack.Equal(et("2027-02-17 16:00")) || !dec.Equal(et("2027-03-01 16:00")) {
		t.Errorf("ack %v decide %v", ack, dec)
	}
	if late := d.Late(et("2027-02-17 16:01")); len(late) != 1 || late[0] != "acknowledgement" {
		t.Errorf("late %v", late)
	}
	// Opened on a Saturday: the clock starts Monday 09:00.
	s := &Dispute{Opened: et("2027-03-13 11:00")}
	if a, _, _ := s.Due(); !a.Equal(et("2027-03-17 09:00")) {
		t.Errorf("weekend start: %v", a)
	}
	// Workflow: an observation dispute must be re-measured before it is decided.
	if err := d.Move(Acknowledged, et("2027-02-16 10:00"), ""); err != nil {
		t.Fatal(err)
	}
	if err := d.Move(Decided, et("2027-02-16 11:00"), "upheld"); err == nil {
		t.Error("decided before re-measurement")
	}
	if late := d.Late(et("2027-02-17 10:30")); len(late) != 1 || late[0] != "re-measurement" {
		t.Errorf("late %v", late)
	}
	d.Move(Remeasured, et("2027-02-16 18:00"), "")
	if err := d.Move(Decided, et("2027-02-24 12:00"), "upheld"); err != nil {
		t.Fatal(err)
	}
	if err := d.Move(Closed, et("2027-02-24 12:05"), ""); err == nil {
		t.Error("upheld dispute closed without a correction")
	}
	if err := d.Move(Corrected, et("2027-02-24 12:30"), ""); err != nil {
		t.Fatal(err)
	}
	if late := d.Late(et("2027-03-05 00:00")); len(late) != 0 {
		t.Errorf("met every clock but late %v", late)
	}
}

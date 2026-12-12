package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/compliance/controls"
)

// controlsCmd: "admin controls check | stale -as-of YYYY-MM-DD -evidence
// FILE" (Stage 5, SOC 2; X-06). check is the matrix's own check (CI runs it
// too); stale lists every control whose latest evidence, as the compliance
// platform exports it, is older on the date than its cycle allows.
func controlsCmd(args []string) error {
	usage := errors.New("controls check | stale -as-of YYYY-MM-DD -evidence FILE | period -from D -to D -instances FILE -events FILE -holidays FILE")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("controls "+args[0], flag.ContinueOnError)
	asOf := fs.String("as-of", "", "the date to judge freshness on")
	evidence := fs.String("evidence", "", "the latest evidence date of each control (JSON)")
	from := fs.String("from", "", "the Type II window's first day")
	to := fs.String("to", "", "its last day (to date, for a window still running)")
	instances := fs.String("instances", "", "periodic controls' instances, from the compliance platform (JSON)")
	events := fs.String("events", "", "event controls' members and when each was done (JSON)")
	holidays := fs.String("holidays", "", "federal holidays in the window (JSON list of dates)")
	if err := fs.Parse(args[1:]); err != nil {
		return usage
	}
	m, err := controls.Matrix()
	if err != nil {
		return err
	}
	switch args[0] {
	case "check":
		p := controls.Check(m)
		for _, x := range p {
			fmt.Println("PROBLEM", x)
		}
		if len(p) > 0 {
			return fmt.Errorf("controls: %d problems", len(p))
		}
		fmt.Printf("controls: %d controls cover all %d criteria in scope\n", len(m), len(controls.Criteria))
		return nil
	case "stale":
		d, err := time.Parse("2006-01-02", *asOf)
		if err != nil || *evidence == "" {
			return usage
		}
		b, err := os.ReadFile(*evidence)
		if err != nil {
			return err
		}
		latest, err := controls.LoadEvidence(b)
		if err != nil {
			return err
		}
		s := controls.Stale(m, latest, d)
		for _, x := range s {
			fmt.Println("STALE", x)
		}
		if len(s) > 0 {
			return fmt.Errorf("controls: %d stale on %s", len(s), *asOf)
		}
		fmt.Printf("controls: nothing stale on %s\n", *asOf)
		return nil
	case "period":
		// Stage 6: the Type II window's populations and every hole in them,
		// weekly from the window's start (docs/stage6/manual-steps.md).
		f, err1 := time.Parse("2006-01-02", *from)
		t, err2 := time.Parse("2006-01-02", *to)
		if err1 != nil || err2 != nil || *instances == "" || *events == "" || *holidays == "" {
			return usage
		}
		read := func(p string) []byte {
			b, err := os.ReadFile(p)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
			return b
		}
		in, err := controls.LoadInstances(read(*instances))
		if err != nil {
			return fmt.Errorf("instances: %w", err)
		}
		ev, err := controls.LoadEvents(read(*events))
		if err != nil {
			return fmt.Errorf("events: %w", err)
		}
		h, err := controls.LoadHolidays(read(*holidays))
		if err != nil {
			return fmt.Errorf("holidays: %w", err)
		}
		pop, fs := controls.Coverage(m, f, t, in, ev, h)
		total := 0
		for _, n := range pop {
			total += n
		}
		for _, x := range fs {
			fmt.Println("FINDING", x)
		}
		fmt.Printf("controls: window %s to %s, %d controls, %d population members, %d findings\n", *from, *to, len(m), total, len(fs))
		if len(fs) > 0 {
			return fmt.Errorf("controls: %d findings: fix each and record its cause", len(fs))
		}
		return nil
	}
	return usage
}

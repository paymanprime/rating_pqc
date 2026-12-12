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
	usage := errors.New("controls check | stale -as-of YYYY-MM-DD -evidence FILE")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("controls "+args[0], flag.ContinueOnError)
	asOf := fs.String("as-of", "", "the date to judge freshness on")
	evidence := fs.String("evidence", "", "the latest evidence date of each control (JSON)")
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
	}
	return usage
}

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/paymanprime/rating_pqc/auditchain"
	"github.com/paymanprime/rating_pqc/internal/appenv"
)

// auditCmd: "admin audit check | checkpoint" (Stage 6, the audit log).
// check verifies every tenant's chain in the database (the nightly job does
// too); checkpoint signs every head that has moved now, through the signing
// service, as the hourly job does.
func auditCmd(ctx context.Context, db *sql.DB, app *appenv.App, args []string) error {
	usage := errors.New("audit check | checkpoint")
	if len(args) != 1 {
		return usage
	}
	j := &auditchain.Jobs{DB: db}
	switch args[0] {
	case "check":
		bad, err := j.Broken(ctx)
		if err != nil {
			return err
		}
		for _, b := range bad {
			fmt.Println("BROKEN", b)
		}
		if len(bad) > 0 {
			return fmt.Errorf("audit: %d chains do not verify", len(bad))
		}
		fmt.Println("audit: every chain verifies")
		return nil
	case "checkpoint":
		if app == nil {
			return errors.New("audit checkpoint needs the application's configuration")
		}
		if j.Signer = app.AuditSigner(); j.Signer == nil {
			return errors.New("set PQR_EXPORT_SIGNER_FUNCTION: checkpoints are signed by the signing service")
		}
		n, err := j.Checkpoint(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("audit: %d heads signed\n", n)
		return nil
	}
	return usage
}

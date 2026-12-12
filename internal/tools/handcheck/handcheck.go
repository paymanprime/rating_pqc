// Package handcheck is the handcheck command, also run as "admin handcheck".
//
// Command handcheck supports the plan's hand check of 200 endpoints (Stage 1
// plan, "The hand check"). The endpoints are measured as a lab check from the
// probe hosts; then:
//
//	handcheck sheet -check ID > sheet.csv     a sheet for the second reader: hosts, addresses and the
//	                                          openssl commands to run on a probe host, with no classes
//	handcheck compare -check ID -sheet F      the reader's classes against the classifier's; exits 1 on
//	                                          any wrong B or D (which blocks the launch), 2 on any other
//	                                          disagreement
//
// The reader fills reader_class (A to E, or NM for not measured) and may add
// notes; the classifier's paths are not shown until the reader has recorded
// a class.
package handcheck

import (
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/store"
)

// Main runs the command with its arguments (without the program name) and
// returns the exit code.
func Main(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: handcheck sheet|compare -check ID [-sheet FILE]")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	check := fs.String("check", "", "check ID")
	sheet := fs.String("sheet", "", "the reader's completed sheet")
	_ = fs.Parse(args[1:])
	code, err := run(args[0], *check, *sheet)
	if err != nil {
		fmt.Fprintln(os.Stderr, "handcheck:", err)
		return 3
	}
	return code
}

type row struct {
	host, status, class string
	addrs               []string
}

func load(ctx context.Context, check string) ([]row, error) {
	c := awsapi.NewClient(appenv.Get("AWS_REGION"))
	dsn, err := appenv.DSN(ctx, c)
	if err != nil {
		return nil, err
	}
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT host, status, COALESCE(class, ''), array(SELECT host(x) FROM unnest(addrs) x) FROM endpoint WHERE check_id = $1 ORDER BY host`, check)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.host, &r.status, &r.class, pq.Array(&r.addrs)); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, sql.ErrNoRows
	}
	return out, rows.Err()
}

func run(cmd, check, sheet string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if check == "" {
		return 0, errors.New("-check is required")
	}
	rows, err := load(ctx, check)
	if err != nil {
		return 0, err
	}
	switch cmd {
	case "sheet":
		w := csv.NewWriter(os.Stdout)
		_ = w.Write([]string{"host", "address", "command", "reader_class", "reader_notes"})
		for _, r := range rows {
			addr := ""
			if len(r.addrs) > 0 {
				addr = r.addrs[0]
			}
			cmd := fmt.Sprintf("openssl s_client -connect %s:443 -servername %s -showcerts </dev/null", addr, r.host)
			_ = w.Write([]string{r.host, addr, cmd, "", ""})
		}
		w.Flush()
		return 0, w.Error()
	case "compare":
		f, err := os.Open(sheet)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		recs, err := csv.NewReader(f).ReadAll()
		if err != nil {
			return 0, err
		}
		reader := map[string]string{}
		for _, rec := range recs[1:] {
			if len(rec) >= 4 {
				reader[rec[0]] = strings.ToUpper(strings.TrimSpace(rec[3]))
			}
		}
		wrongBD, other, agree := 0, 0, 0
		for _, r := range rows {
			mine := r.class
			if r.status != "measured" {
				mine = "NM"
			}
			theirs, ok := reader[r.host]
			switch {
			case !ok || theirs == "":
				fmt.Printf("MISSING  %s: no class from the reader\n", r.host)
				other++
			case theirs == mine:
				agree++
			case mine == "B" || mine == "D":
				fmt.Printf("WRONG %s  %s: classifier %s, reader %s (blocks the launch)\n", mine, r.host, mine, theirs)
				wrongBD++
			default:
				fmt.Printf("DIFFER   %s: classifier %s, reader %s\n", r.host, mine, theirs)
				other++
			}
		}
		fmt.Printf("%d agree, %d wrong B or D, %d other disagreements\n", agree, wrongBD, other)
		switch {
		case wrongBD > 0:
			return 1, nil
		case other > 0:
			return 2, nil
		}
		return 0, nil
	}
	return 0, fmt.Errorf("unknown command %q", cmd)
}

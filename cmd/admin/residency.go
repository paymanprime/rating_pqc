package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/residency"
)

// residencyCmd: "admin residency setup -stack eu | publish | subscribe -name
// from_us [-peer CONNINFO] [-copy] | check" (Stage 5 plan, "Replication").
// setup once per stack before any tenant is created there (the migrate step
// does it from PQR_STACK); publish and subscribe once each side; check after
// every migration (the migrate step), every hour (the worker), and in CI.
//
// Without -peer, subscribe connects to PQR_REPLICATION_PEER_HOST as the
// other stack's replication role, whose password it reads from the secret
// PQR_REPLICATION_PEER_SECRET (an ARN in the other region), over TLS.
func residencyCmd(ctx context.Context, db *sql.DB, args []string) error {
	usage := errors.New("residency setup -stack us|eu | publish | subscribe -name NAME [-peer CONNINFO] [-copy] | check")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("residency "+args[0], flag.ContinueOnError)
	stack := fs.String("stack", "", "this database's stack")
	name := fs.String("name", "", "the subscription's name, such as from_us")
	peer := fs.String("peer", os.Getenv("PQR_REPLICATION_PEER"), "the other stack's database, as the replication role (key=value form)")
	cp := fs.Bool("copy", false, "copy the peer's existing shared rows first")
	if err := fs.Parse(args[1:]); err != nil {
		return usage
	}
	switch args[0] {
	case "setup":
		return residency.Setup(ctx, db, *stack)
	case "publish":
		return residency.Publish(ctx, db)
	case "subscribe":
		if *peer == "" {
			p, err := peerConnInfo(ctx, os.Getenv("PQR_REPLICATION_PEER_HOST"), os.Getenv("PQR_REPLICATION_PEER_SECRET"))
			if err != nil {
				return err
			}
			*peer = p
		}
		if *name == "" || *peer == "" {
			return usage
		}
		return residency.Subscribe(ctx, db, *name, *peer, *cp)
	case "check":
		s, err := residency.Stack(ctx, db)
		if err != nil {
			return err
		}
		v, err := residency.Violations(ctx, db)
		if err != nil {
			return err
		}
		for _, x := range v {
			fmt.Println("VIOLATION", x)
		}
		if len(v) > 0 {
			return fmt.Errorf("residency: %d violations in the %s stack", len(v), s)
		}
		fmt.Printf("residency: the %s stack has no violations\n", s)
		return nil
	}
	return usage
}

// peerConnInfo is the other stack's database, as its replication role.
func peerConnInfo(ctx context.Context, host, secret string) (string, error) {
	if host == "" || secret == "" {
		return "", errors.New("residency subscribe: give -peer, or set PQR_REPLICATION_PEER_HOST and PQR_REPLICATION_PEER_SECRET")
	}
	pw, err := awsapi.NewClient(appenv.Get("AWS_REGION")).GetSecretString(ctx, secret)
	if err != nil {
		return "", fmt.Errorf("the peer's replication password: %w", err)
	}
	return replicationConnInfo(host, strings.TrimSpace(pw))
}

// replicationConnInfo builds a key=value connection string; the residency
// package refuses quotes and backslashes, so values are checked here too.
func replicationConnInfo(host, password string) (string, error) {
	if strings.ContainsAny(host+password, " '\\\x00") || host == "" || password == "" {
		return "", errors.New("residency subscribe: the peer's host or password has characters a connection string cannot carry")
	}
	return fmt.Sprintf("host=%s port=5432 dbname=pqr user=%s password=%s sslmode=require", host, residency.ReplicationRole, password), nil
}

// moveArgs lets "tenant move copy" name the other stack's database by its
// address and its master secret (-to-host H -to-secret ARN) instead of a
// connection string with a password in the task's command. It returns the
// arguments with -to filled in, in-process.
func moveArgs(ctx context.Context, args []string) ([]string, error) {
	if len(args) < 2 || args[0] != "move" || args[1] != "copy" {
		return args, nil
	}
	var host, secret string
	var rest []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "-to-host" || a == "-to-secret") && i+1 < len(args):
			if a == "-to-host" {
				host = args[i+1]
			} else {
				secret = args[i+1]
			}
			i++
		default:
			rest = append(rest, a)
		}
	}
	if secret == "" {
		return rest, nil
	}
	if host == "" {
		host = os.Getenv("PQR_REPLICATION_PEER_HOST")
	}
	raw, err := awsapi.NewClient(appenv.Get("AWS_REGION")).GetSecretString(ctx, secret)
	if err != nil {
		return nil, fmt.Errorf("tenant move: the other stack's master secret: %w", err)
	}
	var c struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal([]byte(raw), &c); err != nil || c.Username == "" || c.Password == "" {
		return nil, errors.New("tenant move: the master secret is not RDS's {username, password}")
	}
	dsn, err := masterConnInfo(host, c.Username, c.Password)
	if err != nil {
		return nil, err
	}
	return append(rest, "-to", dsn), nil
}

// masterConnInfo is the other stack's database as its master user, over TLS.
func masterConnInfo(host, user, password string) (string, error) {
	if host == "" || strings.ContainsAny(host+user+password, " '\\\x00") {
		return "", errors.New("tenant move: the other database's host or credentials have characters a connection string cannot carry")
	}
	return fmt.Sprintf("host=%s port=5432 dbname=pqr user=%s password=%s sslmode=require", host, user, password), nil
}

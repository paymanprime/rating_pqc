// Command denylist publishes and reviews the signed deny list.
//
//	denylist publish                       # scheduled every five minutes
//	denylist show                          # print the current list
//	denylist held                          # list requests held for review
//	denylist approve -ref OPT-... -reason "..." -by NAME
//	denylist decline -ref OPT-... -reason "..." -by NAME
//	denylist remove -type domain -value example.com -reason "..." -by NAME
//	denylist pubkey                        # the public key, PEM, for probe images
//	denylist verify -pub key.pem -file signed.json
//
// Environment: AWS_REGION, DENYLIST_BUCKET, OPTOUT_QUEUE_URL,
// DENYLIST_KMS_KEY (default alias/denylist-signing).
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/internal/denylistpub"
	"github.com/paymanprime/rating_pqc/probe/denylist"
)

type sqsQueue struct {
	c   *awsapi.Client
	url string
}

func (q sqsQueue) Receive(ctx context.Context, max int) ([]denylistpub.Message, error) {
	ms, err := q.c.ReceiveMessages(ctx, q.url, max, 0, 5*time.Minute)
	out := make([]denylistpub.Message, len(ms))
	for i, m := range ms {
		out[i] = denylistpub.Message{ID: m.ID, Receipt: m.ReceiptHandle, Body: m.Body, SentAt: m.SentAt()}
	}
	return out, err
}
func (q sqsQueue) Delete(ctx context.Context, r string) error {
	return q.c.DeleteMessage(ctx, q.url, r)
}

type s3Store struct {
	c      *awsapi.Client
	bucket string
}

func (s s3Store) Get(ctx context.Context, k string) ([]byte, error) {
	return s.c.GetObject(ctx, s.bucket, k)
}
func (s s3Store) Put(ctx context.Context, k, ct string, b []byte) error {
	return s.c.PutObject(ctx, s.bucket, k, ct, b)
}
func (s s3Store) PutIfAbsent(ctx context.Context, k, ct string, b []byte) error {
	return s.c.PutObjectIfAbsent(ctx, s.bucket, k, ct, b)
}
func (s s3Store) Delete(ctx context.Context, k string) error {
	return s.c.DeleteObject(ctx, s.bucket, k)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: denylist publish|show|held|approve|decline|remove|pubkey|verify")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "denylist:", err)
		os.Exit(1)
	}
}

func run(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	ref := fs.String("ref", "", "request reference")
	reason := fs.String("reason", "", "reason, recorded")
	by := fs.String("by", "", "your name, recorded")
	typ := fs.String("type", "", "entry type: host, domain or prefix")
	value := fs.String("value", "", "entry value")
	pubPath := fs.String("pub", "", "public key PEM")
	file := fs.String("file", "", "signed list JSON")
	_ = fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	if cmd == "verify" {
		return verify(*pubPath, *file)
	}
	c := awsapi.NewClient("")
	signer := awsapi.KMSSigner{C: c, KeyID: env("DENYLIST_KMS_KEY", "alias/denylist-signing")}
	p := &denylistpub.Publisher{
		Q: sqsQueue{c, os.Getenv("OPTOUT_QUEUE_URL")}, S: s3Store{c, os.Getenv("DENYLIST_BUCKET")},
		Signer: signer, KeyID: signer.KeyID, Metrics: c, Log: slog.New(slog.NewJSONHandler(os.Stdout, nil)),
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	switch cmd {
	case "publish":
		if os.Getenv("DENYLIST_BUCKET") == "" || os.Getenv("OPTOUT_QUEUE_URL") == "" {
			return errors.New("DENYLIST_BUCKET and OPTOUT_QUEUE_URL are required")
		}
		res, err := p.Publish(ctx)
		if err != nil {
			return err
		}
		return out.Encode(res)
	case "show":
		l, err := p.Current(ctx)
		if err != nil || l == nil {
			return fmt.Errorf("no current list (%v)", err)
		}
		fmt.Printf("serial %d issued %s, %d entries\n", l.Serial, l.IssuedAt.Format(time.RFC3339), len(l.Entries))
		for _, e := range l.Entries {
			fmt.Println(denylistpub.ScopeLine(e))
		}
		return nil
	case "held":
		return errors.New("list s3://$DENYLIST_BUCKET/denylist/held/ (one JSON file per request), then approve or decline each")
	case "approve", "decline":
		d, err := p.Decide(ctx, *ref, cmd == "approve", *reason, *by)
		if err != nil {
			return err
		}
		return out.Encode(d)
	case "remove":
		r, err := p.Remove(ctx, *typ, *value, *reason, *by)
		if err != nil {
			return err
		}
		return out.Encode(r)
	case "pubkey":
		k, err := signer.PublicKey(ctx)
		if err != nil {
			return err
		}
		der, _ := x509.MarshalPKIXPublicKey(k)
		return pem.Encode(os.Stdout, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
	}
	return fmt.Errorf("unknown command %q", cmd)
}

// verify checks a signed list offline, as a probe host would (A-13 evidence).
func verify(pubPath, file string) error {
	pb, err := os.ReadFile(pubPath)
	if err != nil {
		return err
	}
	blk, _ := pem.Decode(pb)
	if blk == nil {
		return errors.New("no PEM block in public key file")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return err
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("not an ECDSA key")
	}
	g := denylist.NewGuard(ec)
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if err := g.Update(b, time.Now()); err != nil {
		return err
	}
	st := g.Status(time.Now())
	fmt.Printf("OK serial %d issued %s (age %.0f s); may probe: %v\n", st.Serial, st.IssuedAt.Format(time.RFC3339), st.AgeSecs, st.MayProbe)
	return nil
}

// Command certrenew keeps the scanner certificate fresh. It runs daily in the
// probe account and renews through Let's Encrypt when fewer than 30 days remain
// or the set of names has changed. It uses an ECDSA P-384 key and DNS-01
// challenges in the scanner zone; its Route 53 permission covers only TXT
// records named _acme-challenge. It writes the key and chain to the
// certificate bucket, from which every responder reloads them hourly.
//
// Environment: AWS_REGION, CERT_BUCKET, SCAN_ZONE_ID (the hosted zone of the
// names), CERT_NAMES (comma list), ACME_CONTACT (mailto:...), ACME_DIRECTORY
// (default Let's Encrypt), CERT_PREFIX (default "scanner"; Stage 1's site
// certificate uses "site").
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/pki/acme"
	"github.com/paymanprime/rating_pqc/web/responder"
)

const (
	accountKey = "acme/account-key.pem"
	renewDays  = 30
	txtTTL     = 60
)

// The chain and key live under CERT_PREFIX.
var (
	prefix   = certPrefix()
	chainKey = prefix + "/fullchain.pem"
	keyKey   = prefix + "/privkey.pem"
)

func certPrefix() string {
	if p := strings.Trim(os.Getenv("CERT_PREFIX"), "/ "); p != "" {
		return p
	}
	return "scanner"
}

type route53 struct {
	c    *awsapi.Client
	zone string
}

func (r route53) change(ctx context.Context, action string, recs map[string][]string) error {
	var ch []awsapi.RecordChange
	for name, vals := range recs {
		q := make([]string, len(vals))
		for i, v := range vals {
			q[i] = `"` + v + `"`
		}
		ch = append(ch, awsapi.RecordChange{Action: action, Name: name, Type: "TXT", TTL: txtTTL, Values: q})
	}
	id, err := r.c.ChangeRecords(ctx, r.zone, "scanner certificate "+strings.ToLower(action), ch)
	if err != nil {
		return err
	}
	return r.c.WaitChange(ctx, id, 5*time.Second)
}

func (r route53) SetTXT(ctx context.Context, recs map[string][]string) error {
	return r.change(ctx, "UPSERT", recs)
}
func (r route53) DeleteTXT(ctx context.Context, recs map[string][]string) error {
	return r.change(ctx, "DELETE", recs)
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("certificate renewal failed", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	bucket, zone := os.Getenv("CERT_BUCKET"), os.Getenv("SCAN_ZONE_ID")
	var names []string
	for _, n := range strings.Split(os.Getenv("CERT_NAMES"), ",") {
		if n = strings.TrimSpace(strings.ToLower(n)); n != "" {
			names = append(names, n)
		}
	}
	if bucket == "" || zone == "" || len(names) == 0 {
		return errors.New("CERT_BUCKET, SCAN_ZONE_ID and CERT_NAMES are required")
	}
	c := awsapi.NewClient("")
	now := time.Now()
	days := daysLeft(ctx, c, bucket, names, now)
	if days > renewDays {
		log.Info("certificate is current", "days_left", days)
		return metric(ctx, c, days)
	}
	acct, err := loadOrCreateKey(ctx, c, bucket)
	if err != nil {
		return err
	}
	dir := os.Getenv("ACME_DIRECTORY")
	if dir == "" {
		dir = acme.LetsEncrypt
	}
	cl := &acme.Client{DirectoryURL: dir, Key: acct, Contact: []string{os.Getenv("ACME_CONTACT")}, Propagation: 30 * time.Second}
	certKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	chain, err := cl.Obtain(ctx, names, certKey, route53{c, zone})
	if err != nil {
		return err
	}
	kb, _ := x509.MarshalECPrivateKey(certKey)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	pair, err := tls.X509KeyPair(chain, keyPEM)
	if err != nil {
		return err
	}
	// Our own rule before anything is served: P-384 leaf, all names, and no
	// P-256 key on any CA certificate in the chain as issued.
	if err := responder.CheckCert(&pair, names, now); err != nil {
		return fmt.Errorf("issued chain fails our own check, not installed: %w", err)
	}
	if err := c.PutObject(ctx, bucket, keyKey, "application/x-pem-file", keyPEM); err != nil {
		return err
	}
	if err := c.PutObject(ctx, bucket, chainKey, "application/x-pem-file", chain); err != nil {
		return err
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	log.Info("certificate renewed", "not_after", leaf.NotAfter, "names", len(names))
	return metric(ctx, c, leaf.NotAfter.Sub(now).Hours()/24)
}

func daysLeft(ctx context.Context, c *awsapi.Client, bucket string, names []string, now time.Time) float64 {
	b, err := c.GetObject(ctx, bucket, chainKey)
	if err != nil {
		return 0
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return 0
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return 0
	}
	have := append([]string(nil), leaf.DNSNames...)
	want := append([]string(nil), names...)
	slices.Sort(have)
	slices.Sort(want)
	if !slices.Equal(have, want) {
		return 0 // the names changed: renew now
	}
	return leaf.NotAfter.Sub(now).Hours() / 24
}

func loadOrCreateKey(ctx context.Context, c *awsapi.Client, bucket string) (*ecdsa.PrivateKey, error) {
	b, err := c.GetObject(ctx, bucket, accountKey)
	if err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("account key: no PEM block")
		}
		return x509.ParseECPrivateKey(blk.Bytes)
	}
	if !errors.Is(err, awsapi.ErrNotFound) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	return k, c.PutObjectIfAbsent(ctx, bucket, accountKey, "application/x-pem-file", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
}

func metric(ctx context.Context, c *awsapi.Client, days float64) error {
	return c.PutMetrics(ctx, "PQR/Conduct", []awsapi.Metric{{Name: "ScannerCertDaysLeft", Value: days, Unit: "None"}})
}

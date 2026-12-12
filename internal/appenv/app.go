package appenv

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"github.com/paymanprime/rating_pqc/dirsync"
	"github.com/paymanprime/rating_pqc/export"
	"github.com/paymanprime/rating_pqc/export/manifest"
	"github.com/paymanprime/rating_pqc/export/sign"
	"github.com/paymanprime/rating_pqc/offline"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/agent"
	"github.com/paymanprime/rating_pqc/connector"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/grading"
	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/ratings"
	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/verify/cmvp"
	"github.com/paymanprime/rating_pqc/verify/e3"
	"github.com/paymanprime/rating_pqc/verify/e4"
	"github.com/paymanprime/rating_pqc/web/app"
)

// AppServer assembles the buyer application, the supplier portal and the
// signer's grading queue (Stage 3) from the environment. It shares the
// database pool, secrets and mail of the free check; the grading queue gets
// its own pool as pqr_grader.
//
//	PQR_QUARANTINE_BUCKET, PQR_QUARANTINE_KMS_KEY   where supplier uploads land, and their key
//	PQR_CONVERTED_BUCKET                            the sandbox's page images and text
//	PQR_CAMPAIGN_FROM, PQR_CAMPAIGN_CONFIG_SET      the campaign mail's sender and SES configuration set
//	PQR_MAX_UPLOAD_MB                               default 25
//	PQR_STAFF_ISSUER, PQR_STAFF_CLIENT_ID, PQR_STAFF_CLIENT_SECRET, PQR_STAFF_EMAILS
//	                                                the signer's single sign-on; unset turns the staff routes off
//	PQR_WORKOS_CLIENT_ID                            buyers' single sign-on through WorkOS (the API key is the
//	                                                secret's workos_api_key); unset turns it off
//	PQR_REQUIRE_PASSKEYS                            "false" lets owners act without a passkey (development only)
//	PQR_STAFF_V3_GRADERS                            V3's outside graders: they sign in like signers, to the blind view only
//	PQR_STAFF_ANALYSTS                              the evidence analysts (Stage 5): they grade the queue; a signer
//	                                                approves their band-moving grades and grades a 10% sample again
func (a *App) AppServer(ctx context.Context, insecure bool) (*app.Server, error) {
	cfg := app.Config{
		BaseURL:          a.Deps.BaseURL,
		CSRFKey:          derive(a.Secrets.CSRFKey, "app-csrf"),
		TokenKey:         derive(a.Secrets.TokenKey, "campaign-links"),
		Insecure:         insecure,
		ContactEmail:     Get("PQR_CONTACT_EMAIL"),
		QuarantineBucket: Get("PQR_QUARANTINE_BUCKET"),
		QuarantineKey:    Get("PQR_QUARANTINE_KMS_KEY"),
	}
	if v := Get("PQR_MAX_UPLOAD_MB"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			return nil, errors.New("PQR_MAX_UPLOAD_MB must be 1 to 100")
		}
		cfg.MaxUpload = int64(n) << 20
	}
	s, err := app.New(cfg, a.Deps.DB, a.Log)
	if err != nil {
		return nil, err
	}
	if s.Region, err = Region(); err != nil {
		return nil, err
	}
	s.ConnectorKey = a.ConnectorKey()
	if from := Get("PQR_CAMPAIGN_FROM"); from != "" {
		s.Mail = Mail{C: a.AWS, From: from, ConfigSet: Get("PQR_CAMPAIGN_CONFIG_SET")}
	} else if a.Deps.Mail != nil {
		s.Mail = a.Deps.Mail
	}
	if cfg.QuarantineBucket != "" {
		s.Uploads = a.AWS
	}
	if b := Get("PQR_CONVERTED_BUCKET"); b != "" {
		s.Pages = Bucket{a.AWS, b}
	}
	rd := &ratings.Deps{DB: a.Deps.DB}
	// Stage 6: custom profiles are checked under the tenant's method, and an
	// approval re-scores the tenant.
	s.ProfileMethod, s.RescoreTenant = rd.MethodAt, ratings.RescoreTenant
	s.AuditRole = Get("PQR_AUDIT_DELIVERY_ROLE")
	s.Impact = func(ctx context.Context, queueID string, rubric float64, grade int) ([]app.BandChange, error) {
		cs, err := rd.Impact(ctx, queueID, rubric, grade)
		out := make([]app.BandChange, len(cs))
		for i, c := range cs {
			out[i] = app.BandChange{From: c.From, To: c.To}
		}
		return out, err
	}
	s.Evidence = a.Evidence()
	s.RequirePasskeys = Get("PQR_REQUIRE_PASSKEYS") != "false"
	if id := Get("PQR_WORKOS_CLIENT_ID"); id != "" {
		if a.Secrets.WorkOS == "" {
			return nil, errors.New("PQR_WORKOS_CLIENT_ID is set but the secret has no workos_api_key")
		}
		s.SSO = &app.SSO{ClientID: id, Secret: a.Secrets.WorkOS, LookupTXT: net.DefaultResolver.LookupTXT}
		// Stage 6: Directory Sync, through the same broker and key.
		s.Directory = a.DirectoryBroker()
	}
	if s.Exports, err = a.Exports(); err != nil {
		return nil, err
	}
	// Stage 6: the on-premises verifier, checking batches with the keys
	// /export-keys.json publishes.
	s.OnPrem, s.OnPremImage = a.OnPrem(s.Exports.Keys), Get("PQR_ONPREM_IMAGE")
	dsn, err := GraderDSN()
	if err != nil {
		return nil, err
	}
	if dsn != "" && Get("PQR_STAFF_ISSUER") != "" {
		if err := Require("PQR_STAFF_CLIENT_ID", "PQR_STAFF_EMAILS"); err != nil {
			return nil, err
		}
		g, err := store.Open(ctx, dsn)
		if err != nil {
			return nil, fmt.Errorf("grader database: %w", err)
		}
		s.Grader = g
		allowed := map[string]bool{}
		for _, e := range strings.Split(Get("PQR_STAFF_EMAILS"), ",") {
			if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
				allowed[e] = true
			}
		}
		// Stage 4: V3's outside graders sign in like signers and may use
		// only the blind-grading view.
		s.V3Graders = map[string]bool{}
		for _, e := range strings.Split(Get("PQR_STAFF_V3_GRADERS"), ",") {
			if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
				allowed[e], s.V3Graders[e] = true, true
			}
		}
		// Stage 5: the evidence analysts grade the queue; a keyed hash
		// picks 10% of their grades for a signer to grade again, blind.
		s.Analysts = map[string]bool{}
		for _, e := range strings.Split(Get("PQR_STAFF_ANALYSTS"), ",") {
			if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
				allowed[e], s.Analysts[e] = true, true
			}
		}
		s.SampleKey = a.SampleKey()
		s.Staff = &app.StaffAuth{Issuer: Get("PQR_STAFF_ISSUER"), ClientID: Get("PQR_STAFF_CLIENT_ID"),
			ClientSecret: os.Getenv("PQR_STAFF_CLIENT_SECRET"), RedirectURL: cfg.BaseURL + "/staff/callback",
			Allowed: allowed, Key: derive(a.Secrets.CSRFKey, "staff-session"), Insecure: insecure}
	}
	return s, nil
}

// Evidence is the signed-handshake side (Stage 4): uploads are kept in the
// results bucket under evidence/, a passing record re-scores the supplier,
// and the global flag signed_handshake turns it on.
//
//	PQR_EVIDENCE_IMAGE   the container image by digest, for the command line suppliers run
func (a *App) Evidence() *app.Evidence {
	db := a.Deps.DB
	svc := &e4.Service{DB: db, Rescore: func(ctx context.Context, tx *sql.Tx, supplier string) error {
		_, err := jobq.Insert(ctx, tx, ratings.KindRescoreSupplier, "e4:"+supplier+":"+fmt.Sprint(time.Now().Unix()/60),
			ratings.SupplierArgs{Supplier: supplier}, time.Time{})
		return err
	}}
	if b := Get("PQR_RESULTS_BUCKET"); b != "" {
		bucket := Bucket{a.AWS, b}
		svc.Store = func(ctx context.Context, k string, body []byte) error {
			return bucket.Put(ctx, k, "application/json", body)
		}
	}
	return &app.Evidence{Service: svc, Image: Get("PQR_EVIDENCE_IMAGE"), Upload: strings.TrimSuffix(a.Deps.BaseURL, "/") + "/evidence/v1/records",
		On: func(ctx context.Context) (bool, error) { return freecheck.BoolFlag(ctx, db, "signed_handshake") }}
}

// Verifiers is the E3 side (Stage 4): structured uploads are read from the
// converted bucket, certificate pages are fetched from NIST, a grade that
// would move a buyer's band waits for the signer, and an applied grade
// re-scores the supplier.
//
//	PQR_CONVERTED_BUCKET   the sandbox's output, read for structured/<artefact>
//	PQR_CMVP_MIRROR        the unofficial mirror for the cross-check; "-" turns it off
func (a *App) Verifiers() *e3.Service {
	db := a.Deps.DB
	rd := &ratings.Deps{DB: db}
	svc := &e3.Service{DB: db, Log: a.Log,
		CMVP: &cmvp.Client{Mirror: Get("PQR_CMVP_MIRROR")},
		Moves: func(ctx context.Context, queueID string, rubric float64, grade int) (bool, error) {
			cs, err := rd.Impact(ctx, queueID, rubric, grade)
			return len(cs) > 0, err
		},
		Rescore: func(ctx context.Context, tx *sql.Tx, supplier string) error {
			_, err := jobq.Insert(ctx, tx, ratings.KindRescoreSupplier, "e3:"+supplier+":"+fmt.Sprint(time.Now().Unix()/60),
				ratings.SupplierArgs{Supplier: supplier}, time.Time{})
			return err
		}}
	if b := Get("PQR_CONVERTED_BUCKET"); b != "" {
		svc.Get = Bucket{a.AWS, b}.Get
	} else {
		svc.Get = func(context.Context, string) ([]byte, error) {
			return nil, errors.New("PQR_CONVERTED_BUCKET is not set")
		}
	}
	return svc
}

// Agent is the extraction agent (Stage 4), or nil until a model is
// configured: the bake-off chooses it, under zero-data-retention terms.
//
//	PQR_MODEL_API     messages, chat or bedrock (the API's wire format)
//	PQR_MODEL_URL     the model API's https address (not for bedrock)
//	PQR_MODEL_NAME    the model; for bedrock, the inference profile, such as eu.anthropic.claude-...
//	PQR_MODEL_KEY     its key (from Secrets Manager; not for bedrock, which uses the task's role)
func (a *App) Agent() *agent.Service {
	api, url, name, key := Get("PQR_MODEL_API"), Get("PQR_MODEL_URL"), Get("PQR_MODEL_NAME"), os.Getenv("PQR_MODEL_KEY")
	var model agent.Model
	switch {
	case api == agent.Bedrock && name != "":
		// Stage 5: the EU stack's agent, through a geographic inference
		// profile in its own region.
		model = &agent.BedrockModel{Profile: name, Invoke: a.AWS.BedrockInvoke}
	case api != "" && url != "" && name != "" && key != "":
		model = &agent.HTTPModel{API: api, URL: url, Model: name, Key: key}
	default:
		return nil
	}
	svc := &agent.Service{DB: a.Deps.DB, Log: a.Log, Bank: evidence.Default(), Model: model,
		On: func(ctx context.Context) (bool, error) { return freecheck.BoolFlag(ctx, a.Deps.DB, "agent") }}
	if b := Get("PQR_CONVERTED_BUCKET"); b != "" {
		svc.Get = Bucket{a.AWS, b}.Get
	} else {
		svc.Get = func(context.Context, string) ([]byte, error) {
			return nil, errors.New("PQR_CONVERTED_BUCKET is not set")
		}
	}
	return svc
}

// derive gives each use of a secret key its own key.
func derive(key []byte, use string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("pqr/" + use))
	return m.Sum(nil)
}

// SampleKey picks the analysts' grades that are graded twice (Stage 5,
// double grading): the graders do not hold it; the auditor's check
// (admin grading check) uses it to reproduce the choice.
func (a *App) SampleKey() []byte { return grading.SampleKey(a.Secrets.TokenKey) }

// ConnectorKey seals and opens the risk-platform connector's client secrets
// (Stage 5): the web service seals, the worker opens.
func (a *App) ConnectorKey() []byte { return connector.SealKey(a.Secrets.TokenKey) }

// CampaignTokenKey is the key campaign links are signed with: the worker
// mails them, the web service checks them.
func (a *App) CampaignTokenKey() []byte { return derive(a.Secrets.TokenKey, "campaign-links") }

// DirectoryBroker is the broker's Directory Sync (Stage 6), with the single
// sign-on API key from the secret; nil when the secret has none.
func (a *App) DirectoryBroker() *dirsync.Broker {
	if a.Secrets.WorkOS == "" {
		return nil
	}
	return &dirsync.Broker{API: Get("PQR_WORKOS_API"), Key: a.Secrets.WorkOS}
}

// OnPrem is the on-premises verifier (Stage 6). The web service checks
// uploads (keys: the published keys file, for the batch's signature); the
// worker signs batches through the signing service. Uploads are kept in the
// results bucket under offline/, and a buyer's accepted run re-scores the
// supplier.
//
//	PQR_ONPREM_IMAGE            the bundle's image, by digest, for the instructions
//	PQR_EXPORT_SIGNER_FUNCTION  the signing service (the worker)
func (a *App) OnPrem(keys func(ctx context.Context) ([]byte, error)) *offline.Service {
	db := a.Deps.DB
	s := &offline.Service{DB: db, Alg: sign.Alg, Log: a.Log,
		Rescore: func(ctx context.Context, tx *sql.Tx, supplier string) error {
			_, err := jobq.Insert(ctx, tx, ratings.KindRescoreSupplier, "onprem:"+supplier+":"+fmt.Sprint(time.Now().Unix()/60),
				ratings.SupplierArgs{Supplier: supplier}, time.Time{})
			return err
		}}
	if keys != nil {
		s.Verifier = func(alg, keyID string, msg, sig []byte) bool {
			b, err := keys(context.Background())
			if err != nil {
				return false
			}
			ks, err := sign.LoadKeys(b)
			return err == nil && sign.Verifier(ks)(alg, keyID, msg, sig)
		}
	}
	if b := Get("PQR_RESULTS_BUCKET"); b != "" {
		bucket := Bucket{a.AWS, b}
		s.Store = func(ctx context.Context, k string, body []byte) error {
			return bucket.Put(ctx, k, "application/x-ndjson", body)
		}
	}
	if f := Get("PQR_EXPORT_SIGNER_FUNCTION"); f != "" {
		s.Signers = []manifest.ContextSigner{export.LambdaSigner{C: a.AWS, Function: f}}
	}
	return s
}

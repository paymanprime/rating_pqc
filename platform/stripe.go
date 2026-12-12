package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Meter is where usage is billed. Stripe is the one we use; tests use a
// fake that, like Stripe, refuses an identifier it has seen in 24 hours.
type MeterSink interface {
	// Send records one meter event. A duplicate identifier is not an error:
	// the event was recorded before (ErrDuplicate wrapped is fine too).
	Send(ctx context.Context, e MeterEvent) error
	// Total is the sum of a customer's events in [from, to), for the
	// monthly reconciliation.
	Total(ctx context.Context, customer string, from, to time.Time) (int64, error)
}

// MeterEvent is one batch, as one meter event.
type MeterEvent struct {
	Identifier string    // the batch ID: Stripe refuses it again within 24 hours
	Customer   string    // cus_...
	Value      int64     // records delivered
	Timestamp  time.Time // when the batch was cut; Stripe accepts 35 days back
}

// ErrDuplicate: the meter already holds an event with this identifier.
var ErrDuplicate = errors.New("platform: duplicate meter event")

// Stripe is Stripe's billing meters: events through the v2 API (validated
// synchronously), summaries through v1.
type Stripe struct {
	Key       string // sk_...
	EventName string // the meter's event_name
	MeterID   string // mtr_..., for summaries
	Version   string // the v2 API version header; empty: DefaultStripeVersion
	API       string // https://api.stripe.com
	Client    *http.Client
}

// DefaultStripeVersion is the API version the v2 meter event call was
// written against.
const DefaultStripeVersion = "2026-11-18.endive"

func (s *Stripe) api() string {
	if s.API != "" {
		return strings.TrimSuffix(s.API, "/")
	}
	return "https://api.stripe.com"
}

func (s *Stripe) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Send posts one meter event (POST /v2/billing/meter_events).
func (s *Stripe) Send(ctx context.Context, e MeterEvent) error {
	if e.Value <= 0 {
		return errors.New("platform: Stripe takes positive values only")
	}
	body, _ := json.Marshal(map[string]any{
		"event_name": s.EventName,
		"identifier": e.Identifier,
		"timestamp":  e.Timestamp.UTC().Format("2006-01-02T15:04:05.000Z"),
		"payload":    map[string]string{"stripe_customer_id": e.Customer, "value": strconv.FormatInt(e.Value, 10)},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.api()+"/v2/billing/meter_events", bytes.NewReader(body))
	if err != nil {
		return err
	}
	v := s.Version
	if v == "" {
		v = DefaultStripeVersion
	}
	req.Header.Set("Authorization", "Bearer "+s.Key)
	req.Header.Set("Stripe-Version", v)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var se struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(b, &se)
	if se.Error.Code == "duplicate_meter_event" {
		return ErrDuplicate
	}
	return fmt.Errorf("stripe: HTTP %d %s: %s", resp.StatusCode, se.Error.Code, se.Error.Message)
}

// Total sums a customer's meter for [from, to) (GET
// /v1/billing/meters/{id}/event_summaries), one day at a time.
func (s *Stripe) Total(ctx context.Context, customer string, from, to time.Time) (int64, error) {
	var total float64
	after := ""
	for page := 0; page < 100; page++ {
		q := url.Values{"customer": {customer}, "start_time": {strconv.FormatInt(from.Unix(), 10)}, "end_time": {strconv.FormatInt(to.Unix(), 10)},
			"value_grouping_window": {"day"}, "limit": {"100"}}
		if after != "" {
			q.Set("starting_after", after)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.api()+"/v1/billing/meters/"+url.PathEscape(s.MeterID)+"/event_summaries?"+q.Encode(), nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+s.Key)
		resp, err := s.client().Do(req)
		if err != nil {
			return 0, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if err != nil {
			return 0, err
		}
		if resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("stripe: event summaries: HTTP %d", resp.StatusCode)
		}
		var p struct {
			Data []struct {
				ID    string  `json:"id"`
				Value float64 `json:"aggregated_value"`
			} `json:"data"`
			HasMore bool `json:"has_more"`
		}
		if err := json.Unmarshal(b, &p); err != nil {
			return 0, err
		}
		for _, d := range p.Data {
			total += d.Value
			after = d.ID
		}
		if !p.HasMore || len(p.Data) == 0 {
			break
		}
	}
	return int64(total + 0.5), nil
}

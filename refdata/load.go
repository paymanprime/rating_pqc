package refdata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/paymanprime/rating_pqc/pki/ccadb"
	"github.com/paymanprime/rating_pqc/pki/cdnranges"
	"github.com/paymanprime/rating_pqc/pki/rootstore"
)

// ErrNoGoodCopy means a source has never had an accepted run.
var ErrNoGoodCopy = errors.New("refdata: no accepted copy")

// LoadRootStore returns the Chrome Root Store in force, with its anchor
// certificates parsed (the parsed JSON omits them), re-derived from the raw
// bundle the job accepted.
func LoadRootStore(ctx context.Context, s Store) (*rootstore.Snapshot, *LastGood, error) {
	_, lg, err := LastGoodParsed(ctx, s, ChromeRootStore{}.Source())
	if err != nil {
		return nil, nil, err
	}
	if lg == nil {
		return nil, nil, ErrNoGoodCopy
	}
	raw, err := s.Get(ctx, RawKey(ChromeRootStore{}.Source(), lg.RawSHA256))
	if err != nil {
		return nil, nil, err
	}
	fs, err := DecodeBundle(raw)
	if err != nil {
		return nil, nil, err
	}
	var in [3][]byte
	for i, p := range StoreFiles {
		b, ok := Get(fs, p)
		if !ok {
			return nil, nil, fmt.Errorf("refdata: bundle %s lacks %s", lg.RawSHA256, p)
		}
		in[i] = b
	}
	snap, err := rootstore.Load(in[0], [][]byte{in[1], in[2]}, lg.UpstreamID, nil)
	return snap, lg, err
}

// LoadCCADB returns the CCADB index in force.
func LoadCCADB(ctx context.Context, s Store) ([]ccadb.Entry, *LastGood, error) {
	p, lg, err := LastGoodParsed(ctx, s, CCADB{}.Source())
	if err != nil || lg == nil {
		return nil, lg, errors.Join(err, ErrNoGoodCopy)
	}
	var out IndexOutput
	if err := json.Unmarshal(p, &out); err != nil {
		return nil, lg, err
	}
	return out.Index, lg, nil
}

// LoadCDNRanges returns the CDN ranges in force.
func LoadCDNRanges(ctx context.Context, s Store) (cdnranges.Set, *LastGood, error) {
	p, lg, err := LastGoodParsed(ctx, s, CDNRanges{}.Source())
	if err != nil || lg == nil {
		return nil, lg, errors.Join(err, ErrNoGoodCopy)
	}
	var set cdnranges.Set
	return set, lg, json.Unmarshal(p, &set)
}

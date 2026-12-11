package freecheck

import (
	"context"
	"database/sql"
	"strings"
)

// Connection budget per endpoint (Stage 2 plan, "Where each probe runs, and
// what it costs"; acceptance test U-10): P1a to P1c, P4's four hellos and the
// drop and draft hellos in one attempt, and twice that with one retry each.
const (
	MaxConnectionsPerAttempt = 9
	MaxConnectionsInAll      = 18
)

// Connections is the busiest endpoint's connection count across some checks.
// Each P1 observation and each codec observation is one connection.
type Connections struct {
	Endpoints  int // endpoints with at least one connection
	MaxAttempt int // most connections to one endpoint in one group attempt
	MaxInAll   int // most connections to one endpoint in all
}

// Within reports whether the budget held.
func (c Connections) Within() bool {
	return c.MaxAttempt <= MaxConnectionsPerAttempt && c.MaxInAll <= MaxConnectionsInAll
}

// CountConnections counts connections per endpoint for the checks.
func CountConnections(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, checkIDs []string) (Connections, error) {
	var c Connections
	err := q.QueryRowContext(ctx, `
WITH conn AS (
  SELECT o.endpoint_id, o.group_id, o.attempt FROM observation o JOIN endpoint e ON e.id = o.endpoint_id WHERE e.check_id = ANY($1)
  UNION ALL
  SELECT o.endpoint_id, o.group_id, o.attempt FROM codec_observation o JOIN endpoint e ON e.id = o.endpoint_id WHERE e.check_id = ANY($1)
), per_attempt AS (
  SELECT endpoint_id, count(*) AS n FROM conn GROUP BY endpoint_id, group_id, attempt
), per_endpoint AS (
  SELECT endpoint_id, count(*) AS n FROM conn GROUP BY endpoint_id
)
SELECT (SELECT count(*) FROM per_endpoint), COALESCE((SELECT max(n) FROM per_attempt), 0), COALESCE((SELECT max(n) FROM per_endpoint), 0)`,
		"{"+strings.Join(checkIDs, ",")+"}").Scan(&c.Endpoints, &c.MaxAttempt, &c.MaxInAll)
	return c, err
}

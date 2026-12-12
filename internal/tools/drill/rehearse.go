package drill

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/store"
)

// Rehearsal is the outcome of a local drill.
type Rehearsal struct {
	Rows                       int
	SizeMiB                    float64
	Backup, Untar, Replay      time.Duration
	Differences                []string
	LateRowAbsent, DroppedBack bool
}

// Passed reports a drill whose restore matched the point exactly.
func (r *Rehearsal) Passed() bool {
	return len(r.Differences) == 0 && r.LateRowAbsent && r.DroppedBack
}

// Rehearse runs the drill on a local PostgreSQL (16 or later; bin is its
// binaries' directory) in dir: a primary archiving its WAL, rows of
// synthetic observations and evidence, a compressed base backup, writes
// after it, a named restore point with checksums taken there, then the
// incident (one more row, a dropped table); the backup restored in a new
// data directory and recovered to the point; and the comparison.
func Rehearse(ctx context.Context, bin, dir string, rows int) (*Rehearsal, error) {
	const port, rport = 55443, 55444
	r := &Rehearsal{Rows: rows}
	// initdb refuses to run as root: then the postgres user runs every
	// server command.
	run := func(args ...string) error {
		var cmd *exec.Cmd
		if os.Geteuid() == 0 {
			q := make([]string, len(args))
			for i, a := range args {
				q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
			}
			cmd = exec.CommandContext(ctx, "su", "postgres", "-c", strings.Join(q, " "))
		} else {
			cmd = exec.CommandContext(ctx, args[0], args[1:]...)
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("drill: %s: %w\n%s", filepath.Base(args[0]), err, out)
		}
		return nil
	}
	own := func(path string) error {
		if os.Geteuid() != 0 {
			return nil
		}
		u, err := user.Lookup("postgres")
		if err != nil {
			return err
		}
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		return os.Chown(path, uid, gid)
	}
	_ = os.RemoveAll(dir)
	for _, d := range []string{dir, filepath.Join(dir, "wal")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		if err := own(d); err != nil {
			return nil, err
		}
	}
	primary, restored := filepath.Join(dir, "primary"), filepath.Join(dir, "restored")
	if err := run(filepath.Join(bin, "initdb"), "-D", primary, "-A", "trust", "-U", "postgres", "-E", "UTF8", "--no-locale"); err != nil {
		return nil, err
	}
	conf := fmt.Sprintf("port=%d\nunix_socket_directories='%s'\nlisten_addresses=''\nwal_level=replica\narchive_mode=on\n"+
		"archive_command='test ! -f %s/wal/%%f && cp %%p %s/wal/%%f'\narchive_timeout=60\nmax_wal_size=4GB\n", port, dir, dir, dir)
	if err := appendFile(filepath.Join(primary, "postgresql.conf"), conf); err != nil {
		return nil, err
	}
	if err := run(filepath.Join(bin, "pg_ctl"), "-D", primary, "-l", filepath.Join(dir, "primary.log"), "-w", "start"); err != nil {
		return nil, err
	}
	defer func() { _ = run(filepath.Join(bin, "pg_ctl"), "-D", primary, "-m", "fast", "stop") }()
	dsn := func(p int) string {
		return fmt.Sprintf("host=%s port=%d user=postgres dbname=postgres sslmode=disable", dir, p)
	}
	db, err := store.Open(ctx, dsn(port))
	if err != nil {
		return nil, err
	}
	defer db.Close()
	x := func(q string, args ...any) error {
		_, err := db.ExecContext(ctx, q, args...)
		return err
	}
	if err := x(`CREATE TABLE observation (id bigint PRIMARY KEY, host text, observed_at timestamptz, chain jsonb);
		CREATE TABLE evidence (id bigint PRIMARY KEY, supplier int, grade int, body text)`); err != nil {
		return nil, err
	}
	if err := x(`INSERT INTO observation SELECT g, 'h' || g || '.example', now() - (g || ' s')::interval,
		jsonb_build_array(jsonb_build_object('alg', 'ecdsa', 'param', 'P-256'), jsonb_build_object('alg', 'rsa', 'bits', 2048, 'ca', true),
		  md5(random()::text) || md5(random()::text) || md5(random()::text) || md5(random()::text) || md5(random()::text) || md5(random()::text))
		FROM generate_series(1, $1::int) g`, rows); err != nil {
		return nil, err
	}
	if err := x(`INSERT INTO evidence SELECT g, g % 1000, g % 5, md5(random()::text) || repeat('e', 268) FROM generate_series(1, $1::int) g`, rows/10); err != nil {
		return nil, err
	}
	var size int64
	if err := db.QueryRowContext(ctx, `SELECT pg_database_size('postgres')`).Scan(&size); err != nil {
		return nil, err
	}
	r.SizeMiB = float64(size) / (1 << 20)
	t := time.Now()
	if err := run(filepath.Join(bin, "pg_basebackup"), "-h", dir, "-p", strconv.Itoa(port), "-U", "postgres", "-D", filepath.Join(dir, "base"),
		"-Ft", "-z", "-X", "none", "-c", "fast"); err != nil {
		return nil, err
	}
	r.Backup = time.Since(t)
	// Work after the backup; then the point we return to, and its checksums.
	if err := x(`INSERT INTO evidence SELECT g, 7, 4, 'after backup' FROM generate_series($1::int, $2::int) g`, rows/10+1, rows/10+50000); err != nil {
		return nil, err
	}
	if err := x(`UPDATE observation SET host = host || '.renamed' WHERE id % 97 = 0`); err != nil {
		return nil, err
	}
	point, err := Checksums(ctx, db, "drill")
	if err != nil {
		return nil, err
	}
	if err := x(`SELECT pg_create_restore_point('drill')`); err != nil {
		return nil, err
	}
	if err := x(`SELECT pg_switch_wal()`); err != nil {
		return nil, err
	}
	// The incident: more work, then a destructive mistake.
	if err := x(`INSERT INTO evidence VALUES (99999999, 1, 1, 'after the restore point')`); err != nil {
		return nil, err
	}
	if err := x(`DROP TABLE observation`); err != nil {
		return nil, err
	}
	if err := x(`SELECT pg_switch_wal()`); err != nil {
		return nil, err
	}
	time.Sleep(2 * time.Second) // the archiver copies the last segment
	// Restore into a new data directory, recovering to the point.
	t = time.Now()
	if err := os.MkdirAll(restored, 0o700); err != nil {
		return nil, err
	}
	if err := own(restored); err != nil {
		return nil, err
	}
	if err := run("tar", "-xzf", filepath.Join(dir, "base", "base.tar.gz"), "-C", restored); err != nil {
		return nil, err
	}
	r.Untar = time.Since(t)
	if err := appendFile(filepath.Join(restored, "postgresql.conf"), fmt.Sprintf("port=%d\narchive_mode=off\nrestore_command='cp %s/wal/%%f %%p'\n"+
		"recovery_target_name='drill'\nrecovery_target_action='promote'\n", rport, dir)); err != nil {
		return nil, err
	}
	sig := filepath.Join(restored, "recovery.signal")
	if err := os.WriteFile(sig, nil, 0o600); err != nil {
		return nil, err
	}
	if err := own(sig); err != nil {
		return nil, err
	}
	if err := run(filepath.Join(bin, "pg_ctl"), "-D", restored, "-l", filepath.Join(dir, "restored.log"), "-w", "-t", "600", "start"); err != nil {
		return nil, err
	}
	defer func() { _ = run(filepath.Join(bin, "pg_ctl"), "-D", restored, "-m", "fast", "stop") }()
	rdb, err := store.Open(ctx, dsn(rport))
	if err != nil {
		return nil, err
	}
	defer rdb.Close()
	for {
		var rec bool
		if err := rdb.QueryRowContext(ctx, `SELECT pg_is_in_recovery()`).Scan(&rec); err != nil {
			return nil, err
		}
		if !rec {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	r.Replay = time.Since(t) - r.Untar
	got, err := Checksums(ctx, rdb, "restored")
	if err != nil {
		return nil, err
	}
	r.Differences = Compare(point, got)
	var late int
	if err := rdb.QueryRowContext(ctx, `SELECT count(*) FROM evidence WHERE id = 99999999`).Scan(&late); err != nil {
		return nil, err
	}
	r.LateRowAbsent = late == 0
	_, r.DroppedBack = got.Tables[`"public"."observation"`]
	return r, nil
}

func appendFile(path, s string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(s); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

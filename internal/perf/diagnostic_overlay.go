package perf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func diagnosticOverlay(ctx context.Context, root, src string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	overlay := filepath.Join(root, "scripts/perf/diagnostic-overlay")
	sql := filepath.Join(src, "internal/store")
	storage := filepath.Join(src, "internal/storage")
	server := filepath.Join(src, "internal/server")
	files := map[string]string{}
	for dir, name := range map[string]string{sql: "sql", storage: "storage", server: "server"} {
		files[filepath.Join(dir, "perf_counters.go")] = filepath.Join(overlay, name+".go.txt")
	}
	rules := []struct {
		file, hash string
		timers     []string
		stmt       string
		edits      []string
	}{
		{filepath.Join(sql, "store.go"), "b0fa064d2d7b6f934aa0a48b7857b75f9ac00c87696fad5c60737f722c2a056f", nil, "", []string{`return sql.Open("sqlite", dsn)`, `return perfSQLite(dsn)`}},
		{filepath.Join(sql, "querycount.go"), "9131d75ac5f985d07aa035f6cf7d95f0d9ce3c9b4527932ca9db91cd61dbb633", []string{"(c *countingConn) QueryContext", "(c *countingConn) ExecContext"}, "defer perfSQLTimer(true)()", []string{
			"return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)", "return wrapPerfRows(c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args))",
			"return c.Conn.(driver.ConnPrepareContext).PrepareContext(ctx, q)", "return wrapPerfStmt(c.Conn.(driver.ConnPrepareContext).PrepareContext(ctx, q))"}},
		{filepath.Join(sql, "dialect.go"), "4e0ef38a267148094ad763f82b946d0a2881a57a1ef83e4f7a387503efa7d077", []string{"(c *pgConn) QueryContext", "(c *pgConn) ExecContext"}, "defer perfSQLTimer(true)()", []string{
			"return c.Conn.QueryContext(ctx, pgRebind(query), args)", "return wrapPerfRows(c.Conn.QueryContext(ctx, pgRebind(query), args))",
			"return c.Conn.PrepareContext(ctx, pgRebind(query))", "return wrapPerfStmt(c.Conn.PrepareContext(ctx, pgRebind(query)))",
			"if _, err := c.Conn.Conn().Exec(ctx,", "defer perfSQLTimer(true)()\n\tif _, err := c.Conn.Conn().Exec(ctx,"}},
		{filepath.Join(storage, "s3.go"), "06d728025970e1a7d819e486fa1616ddd09dc4661d233c1181f0ff8a5454a5fe", []string{"(s *S3) Put", "(s *S3) Get", "(s *S3) Stat", "(s *S3) Delete", "(s *S3) List"}, "defer perfS3Timer()()", []string{"return obj, nil", "return perfBody{obj}, nil"}},
		{filepath.Join(server, "server.go"), "e56ea5b9692cbcdb20c235b599084db3f08a2fb468f3ffe78efb5ed658165c67", nil, "", []string{"col.Start()", "perfSignal(ctx, st)\n\tcol.Start()", "col.Request(r.URL.Path, sw.status)", "perfRequests.Add(1)\n\t\tperfTime.Add(time.Since(start).Nanoseconds())\n\t\tcol.Request(r.URL.Path, sw.status)"}},
	}
	for _, r := range rules {
		content, err := os.ReadFile(r.file)
		if err != nil {
			return "", err
		}
		if fixtureHash(content) != r.hash {
			return "", fmt.Errorf("diagnostic overlay requires matching v0.7.2 sources: %s", filepath.Base(r.file))
		}
		text := string(content)
		for _, fn := range r.timers {
			head := "func " + fn + "("
			_, tail, ok := strings.Cut(text, head)
			if !ok {
				return "", errors.New("missing diagnostic target")
			}
			line, _, _ := strings.Cut(tail, "\n")
			r.edits = append(r.edits, head+line, head+line+"\n\t"+r.stmt)
		}
		for i := 0; i < len(r.edits); i += 2 {
			if strings.Count(text, r.edits[i]) != 1 {
				return "", errors.New("ambiguous diagnostic target")
			}
			text = strings.Replace(text, r.edits[i], r.edits[i+1], 1)
		}
		dst := filepath.Join(filepath.Dir(src), "diag-"+filepath.Base(r.file))
		if err = os.WriteFile(dst, []byte(text), 0600); err != nil {
			return "", err
		}
		files[r.file] = dst
	}
	dst := filepath.Join(filepath.Dir(src), "overlay.json")
	b, err := json.Marshal(map[string]any{"Replace": files})
	if err != nil {
		return "", err
	}
	return dst, os.WriteFile(dst, b, 0600)
}

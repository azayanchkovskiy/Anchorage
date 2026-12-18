package perf

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func atomicFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func saveJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return atomicFile(path, append(b, '\n'))
}

func digestFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

type output struct {
	path         string
	meta         runMeta
	measurements map[string]map[string]*runSamples
	counters     []Counters
	raw          *os.File
	buffer       *bufio.Writer
	enc          *json.Encoder
	err          error
	count        int
}

func openOutput(dir string, m runMeta) (*output, error) {
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	if err := saveJSON(filepath.Join(dir, "manifest.json"), m); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "samples.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	buf := bufio.NewWriterSize(f, 65536)
	return &output{path: dir, meta: m, measurements: make(map[string]map[string]*runSamples), raw: f, buffer: buf, enc: json.NewEncoder(buf)}, nil
}

func (o *output) emit(v Sample) {
	if o.err != nil {
		return
	}
	o.count++
	if o.count > 5000000 {
		o.err = errors.New("sample safety limit exceeded")
		return
	}
	if o.err = o.enc.Encode(v); o.err != nil {
		return
	}
	if strings.TrimPrefix(v.Scenario, "background.") == "write.poll" && v.Error == "" && (v.Status == 404 || v.Status == 200) {
		return
	}
	groups := o.measurements[v.Scenario]
	if groups == nil {
		groups = make(map[string]*runSamples)
		o.measurements[v.Scenario] = groups
	}
	r := groups[v.Series]
	if r == nil {
		r = &runSamples{}
		r.Series = v.Series
		groups[v.Series] = r
	}
	o.err = r.add(v)
}

func (o *output) close() error { return errors.Join(o.err, o.buffer.Flush(), o.raw.Close()) }

func (o *output) record(c Counters) error {
	o.counters = append(o.counters, c)
	f, err := os.OpenFile(filepath.Join(o.path, "counters.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	return errors.Join(json.NewEncoder(f).Encode(c), f.Close(), o.buffer.Flush(), o.err)
}

type results struct {
	Meta     runMeta
	Counters []Counters
	Groups   map[string]Summary
}

func (o *output) finish() (results, error) {
	r := results{o.meta, o.counters, map[string]Summary{}}
	for name, groups := range o.measurements {
		s := Summary{Profile: o.meta.Profile, Role: o.meta.Cell.Role, Phase: o.meta.Cell.Phase, Scenario: name, Ranges: make(map[string]MetricRange)}
		r.Groups[name] = finishSummary(s, groups)
	}
	if err := saveJSON(filepath.Join(o.path, "summary.json"), r.Groups); err != nil {
		return r, err
	}
	if err := atomicFile(filepath.Join(o.path, "report.md"), []byte(r.markdown())); err != nil {
		return r, err
	}
	if err := r.validate(); err != nil {
		return r, err
	}
	return r, seal(o.path)
}

func (r results) validate() error {
	if err := compatible(r.Meta, r.Meta, r.Counters, r.Counters, "aa"); err != nil {
		return err
	}
	if len(r.Groups) == 0 {
		return errors.New("no results")
	}
	for k, s := range r.Groups {
		if k != s.Scenario || s.Profile != r.Meta.Profile || s.Role != r.Meta.Cell.Role || s.Phase != r.Meta.Cell.Phase || len(s.Series) != 3 {
			return fmt.Errorf("incomplete or inconsistent series %s", k)
		}
		for i, sr := range s.Series {
			if sr.Series != fmt.Sprint(i+1) || sr.Successes != sr.Attempts || sr.Attempts == 0 {
				return fmt.Errorf("failed or missing sample in %s", k)
			}
		}
	}
	return nil
}

func (r results) markdown() string {
	var w strings.Builder
	fmt.Fprintf(&w, "# %s\n\n", r.Meta.Cell.ID())
	if r.Meta.Profile == "smoke" {
		w.WriteString("Проверка стенда. Вывод об ускорении не делается.\n\n")
	}
	if r.Meta.Diagnostic {
		w.WriteString("Диагностическая сборка. Сравнение с обычной сборкой исключено.\n\n")
	}
	w.WriteString("Медианы показателей по сериям в мс. В скобках минимум и максимум. Прочерк означает недостаточную выборку. При n < 20 исходные времена в нс приведены в summary.json.\n\n| Действие | Попыток | Ошибок | p50 | p95 | p99 | МиБ/с |\n|---|---:|---:|---|---|---|---:|\n")
	names := slices.Sorted(maps.Keys(r.Groups))
	slices.SortStableFunc(names, func(a, b string) int {
		return cmp.Compare(r.Groups[b].Ranges["p50_ns"].Median, r.Groups[a].Ranges["p50_ns"].Median)
	})
	for _, name := range names {
		s := r.Groups[name]
		n, failed := 0, 0
		for _, v := range s.Series {
			n += v.Attempts
			failed += v.Attempts - v.Successes
		}
		fmt.Fprintf(&w, "| %s | %d | %d |", name, n, failed)
		for _, key := range []string{"p50_ns", "p95_ns", "p99_ns", "mib_per_sec"} {
			v, ok := s.Ranges[key]
			if !ok {
				w.WriteString(" — |")
				continue
			}
			scale := 1e6
			if key == "mib_per_sec" {
				scale = 1
			}
			fmt.Fprintf(&w, " %.3f (%.3f–%.3f) |", v.Median/scale, v.Min/scale, v.Max/scale)
		}
		w.WriteString("\n")
	}
	w.WriteString("\n| Серия | CPU, с | Пик RSS, МиБ | SQL, шт. | S3, шт. | Публикаций/с |\n|---|---:|---:|---:|---:|---:|\n")
	for i, c := range r.Counters {
		sql, s3, rate := "—", "—", "—"
		if c.Diagnostic {
			sql, s3 = fmt.Sprint(c.SQLCount), fmt.Sprint(c.S3Count)
		}
		for _, name := range []string{"write.visible", "background.write.visible"} {
			if ss := r.Groups[name].Series; i < len(ss) && c.ClientNS > 0 {
				rate = fmt.Sprintf("%.3f", float64(ss[i].Successes)*1e9/float64(c.ClientNS))
			}
		}
		fmt.Fprintf(&w, "| %d | %.3f | %.2f | %s | %s | %s |\n", i+1, float64(c.CPUTimeNS)/1e9, float64(c.PeakRSSBytes)/(1<<20), sql, s3, rate)
	}
	return w.String()
}

func readResults(dir string) (results, error) {
	var r results
	if err := checkSeal(dir); err != nil {
		return r, err
	}
	for file, dest := range map[string]any{"manifest.json": &r.Meta, "summary.json": &r.Groups} {
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			return r, err
		}
		if err = json.Unmarshal(data, dest); err != nil {
			return r, err
		}
	}
	f, err := os.Open(filepath.Join(dir, "counters.jsonl"))
	if err != nil {
		return r, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	for dec.More() {
		var c Counters
		if err = dec.Decode(&c); err != nil {
			return r, err
		}
		r.Counters = append(r.Counters, c)
	}
	if err := r.validate(); err != nil {
		return r, err
	}
	return r, nil
}

func compareResults(a, b results, factor string) (string, error) {
	if err := errors.Join(a.validate(), b.validate(), compatible(a.Meta, b.Meta, a.Counters, b.Counters, factor)); err != nil {
		return "", err
	}
	if len(a.Groups) != len(b.Groups) {
		return "", errors.New("different measured scenarios")
	}
	var w strings.Builder
	fmt.Fprintf(&w, "## Сравнение %s · %s → %s\n\n", factor, a.Meta.Revision, b.Meta.Revision)
	quick := a.Meta.Profile == "smoke" || a.Meta.Diagnostic
	if quick {
		w.WriteString("Пробная или диагностическая серия без вывода об ускорении.\n\n")
	}
	w.WriteString("| Сценарий | Метрика | Изменение | Оценка |\n|---|---|---:|---|\n")
	for _, name := range slices.Sorted(maps.Keys(a.Groups)) {
		d, err := Compare(a.Groups[name], b.Groups[name])
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		for _, key := range slices.Sorted(maps.Keys(d.Metrics)) {
			x := d.Metrics[key]
			if quick {
				x.Verdict = "—"
			}
			if factor == "aa" && key == "p95_ns" && x.Verdict == "improved" {
				return "", fmt.Errorf("false A/A improvement in %s, inspect the environment", name)
			}
			if factor == "aa" && (x.Verdict == "improved" || x.Verdict == "regressed") {
				x.Verdict = "шум A/A"
			}
			fmt.Fprintf(&w, "| %s | %s | %+.2f%% | %s |\n", name, key, x.Percent, x.Verdict)
		}
	}
	return w.String(), nil
}

func CompareDirs(before, after string) (string, error) {
	a, err := readResults(before)
	if err != nil {
		return "", err
	}
	b, err := readResults(after)
	if err != nil {
		return "", err
	}
	factor := "aa"
	if a.Meta.Revision != b.Meta.Revision {
		factor = "revision"
	}
	return compareResults(a, b, factor)
}

func resultHashes(dir string) (map[string]string, error) {
	m := map[string]string{}
	for _, name := range []string{"samples.jsonl", "counters.jsonl", "summary.json", "manifest.json", "report.md"} {
		p := filepath.Join(dir, name)
		if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return nil, fmt.Errorf("missing or unsafe result file %s", name)
		}
		hash, err := digestFile(p)
		if err != nil {
			return nil, err
		}
		m[name] = hash
	}
	return m, nil
}

func seal(dir string) error {
	hashes, err := resultHashes(dir)
	if err != nil {
		return err
	}
	return saveJSON(filepath.Join(dir, "sha256.json"), hashes)
}

func checkSeal(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "sha256.json"))
	if err != nil {
		return err
	}
	var expected map[string]string
	actual, err := resultHashes(dir)
	if err != nil {
		return err
	}
	if json.Unmarshal(raw, &expected) != nil || !maps.Equal(expected, actual) {
		return errors.New("incomplete or modified results")
	}
	return nil
}

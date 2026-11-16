package docs

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func TestPagesOrderAndContent(t *testing.T) {
	want := []string{"guide", "clients", "api", "scanning", "storage", "about"}
	if len(Pages) != len(want) {
		t.Fatalf("pages: %+v", Pages)
	}
	for i, p := range Pages {
		if p.Slug != want[i] || p.Title == "" {
			t.Fatalf("page %d: %+v", i, p)
		}
		got, b, ok := Lookup(p.Slug)
		if !ok || got != p || len(b) == 0 || !bytes.HasPrefix(b, []byte("# ")) {
			t.Fatalf("lookup %s: ok=%v page=%+v len=%d", p.Slug, ok, got, len(b))
		}
	}
	if p, _, _ := Lookup("guide"); p.Title != "Руководство пользователя" || p.File != "GUIDE.md" {
		t.Fatalf("guide: %+v", p)
	}
}

func TestLookupRejectsInternalAndUnknown(t *testing.T) {
	for _, slug := range []string{"", "review", "REVIEW", "REVIEW.md", "plan", "GUIDE.md", "../PLAN", "nope"} {
		if _, b, ok := Lookup(slug); ok || b != nil {
			t.Fatalf("Lookup(%q) should fail", slug)
		}
	}
	for _, p := range Pages {
		if p.File == "REVIEW.md" || p.File == "PLAN.md" {
			t.Fatalf("internal file listed: %+v", p)
		}
	}
}

func TestPagesEnglish(t *testing.T) {
	wantTitles := map[string]string{
		"guide": "User guide", "clients": "Connecting clients", "api": "REST API",
		"scanning": "Vulnerability scanning", "storage": "Storage and S3", "about": "About",
	}
	cyr := regexp.MustCompile(`[А-Яа-яЁё]`)
	for _, p := range Pages {
		if p.TitleEn != wantTitles[p.Slug] || p.FileEn != "en/"+p.File {
			t.Fatalf("page %s: %+v", p.Slug, p)
		}
		if p.TitleFor("en") != p.TitleEn || p.TitleFor("ru") != p.Title || p.TitleFor("") != p.Title || p.TitleFor("EN") != p.Title {
			t.Fatalf("TitleFor %s", p.Slug)
		}
		_, ru, ok := LookupLang(p.Slug, "ru")
		_, ru2, _ := Lookup(p.Slug)
		if !ok || !bytes.Equal(ru, ru2) {
			t.Fatalf("LookupLang(%s, ru) differs from Lookup", p.Slug)
		}
		got, en, ok := LookupLang(p.Slug, "en")
		if !ok || got != p || !bytes.HasPrefix(en, []byte("# ")) || bytes.Equal(en, ru) {
			t.Fatalf("LookupLang(%s, en): ok=%v len=%d", p.Slug, ok, len(en))
		}
		want, _ := FS.ReadFile(p.FileEn)
		if !bytes.Equal(en, want) {
			t.Fatalf("LookupLang(%s, en) is not %s", p.Slug, p.FileEn)
		}
		// The first heading must be English.
		if first, _, _ := bytes.Cut(en, []byte("\n")); cyr.Match(first) {
			t.Errorf("%s: English title line %q", p.FileEn, first)
		}
		for _, lang := range []string{"", "de", "EN", "en-US", "ru"} {
			if _, b, ok := LookupLang(p.Slug, lang); !ok || !bytes.Equal(b, ru) {
				t.Errorf("LookupLang(%s, %q) should be Russian", p.Slug, lang)
			}
		}
	}
	for _, slug := range []string{"", "review", "REVIEW", "plan", "en/GUIDE.md", "GUIDE.md", "nope"} {
		if _, b, ok := LookupLang(slug, "en"); ok || b != nil {
			t.Fatalf("LookupLang(%q, en) should fail", slug)
		}
	}
}

func TestLookupFallback(t *testing.T) {
	fsys := fstest.MapFS{
		"A.md":    {Data: []byte("# А")},
		"B.md":    {Data: []byte("# Б")},
		"en/A.md": {Data: []byte("# A")},
	}
	pages := []Page{
		{Slug: "a", File: "A.md", FileEn: "en/A.md"},
		{Slug: "b", File: "B.md", FileEn: "en/B.md"}, // translation missing
		{Slug: "c", File: "B.md"},                    // no translation configured
		{Slug: "d", File: "D.md", FileEn: "en/A.md"}, // Russian source missing
	}
	for _, tc := range []struct {
		slug, lang, want string
		ok               bool
	}{
		{"a", "en", "# A", true}, {"a", "ru", "# А", true}, {"a", "xx", "# А", true},
		{"b", "en", "# Б", true}, {"c", "en", "# Б", true},
		{"d", "en", "# A", true}, {"d", "ru", "", false},
		{"zz", "en", "", false},
	} {
		_, b, ok := lookupIn(fsys, pages, tc.slug, tc.lang)
		if ok != tc.ok || string(b) != tc.want {
			t.Errorf("lookupIn(%s, %s) = %q %v, want %q %v", tc.slug, tc.lang, b, ok, tc.want, tc.ok)
		}
	}
}

// mdShape counts fenced code blocks and headings (levels 1 and 2) outside
// code blocks, as a sanity check that a translation is complete.
func mdShape(md []byte) (fences, h1, h2 int) {
	fence := regexp.MustCompile("^\\s*(`{3,}|~{3,})")
	sc := bufio.NewScanner(bytes.NewReader(md))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	open := ""
	for sc.Scan() {
		line := sc.Text()
		if m := fence.FindStringSubmatch(line); m != nil {
			if open == "" {
				open = m[1][:1]
				fences++
			} else if strings.HasPrefix(strings.TrimSpace(line), open) {
				open = ""
			}
			continue
		}
		if open != "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "# "):
			h1++
		case strings.HasPrefix(line, "## "):
			h2++
		}
	}
	return
}

func TestEnglishMatchesRussianShape(t *testing.T) {
	for _, p := range Pages {
		ru, err := FS.ReadFile(p.File)
		if err != nil {
			t.Fatal(err)
		}
		en, err := FS.ReadFile(p.FileEn)
		if err != nil {
			t.Errorf("%s: no English counterpart: %v", p.Slug, err)
			continue
		}
		rf, r1, r2 := mdShape(ru)
		ef, e1, e2 := mdShape(en)
		if rf != ef || r1 != e1 || r2 != e2 {
			t.Errorf("%s: ru has %d code blocks, %d h1, %d h2; en has %d, %d, %d", p.Slug, rf, r1, r2, ef, e1, e2)
		}
		if r1 != 1 {
			t.Errorf("%s: %d top-level titles", p.Slug, r1)
		}
	}
}

// Package docs embeds the user-facing documentation (Markdown) so the web UI
// can serve it. Only the pages listed in Pages are public; internal notes
// that happen to live in this directory (e.g. REVIEW.md) are never returned
// by Lookup.
//
// Russian is the primary language (GUIDE.md, ...); English translations live
// in en/ under the same base names. LookupLang picks the translation and
// falls back to Russian when it is missing.
package docs

import (
	"embed"
	"io/fs"
)

//go:embed GUIDE.md CLIENTS.md API.md SCANNING.md STORAGE.md ABOUT.md en/*.md
var FS embed.FS

// Languages.
const (
	LangRu = "ru"
	LangEn = "en"
)

// NormalizeLang maps a requested language to a supported one: "en" stays
// "en", anything else (empty, unknown, wrong case) is the default "ru".
func NormalizeLang(lang string) string {
	if lang == LangEn {
		return LangEn
	}
	return LangRu
}

// Page is one documentation page.
type Page struct {
	Slug    string `json:"slug"`
	Title   string `json:"title"`
	File    string `json:"file"`
	TitleEn string `json:"title_en"`
	FileEn  string `json:"file_en"`
}

// TitleFor returns the page title in the given language (Russian unless
// lang is "en" and an English title exists).
func (p Page) TitleFor(lang string) string {
	if NormalizeLang(lang) == LangEn && p.TitleEn != "" {
		return p.TitleEn
	}
	return p.Title
}

// Pages lists the public documentation pages in display order.
var Pages = []Page{
	{Slug: "guide", Title: "Руководство пользователя", File: "GUIDE.md", TitleEn: "User guide", FileEn: "en/GUIDE.md"},
	{Slug: "clients", Title: "Подключение клиентов", File: "CLIENTS.md", TitleEn: "Connecting clients", FileEn: "en/CLIENTS.md"},
	{Slug: "api", Title: "REST API", File: "API.md", TitleEn: "REST API", FileEn: "en/API.md"},
	{Slug: "scanning", Title: "Сканирование уязвимостей", File: "SCANNING.md", TitleEn: "Vulnerability scanning", FileEn: "en/SCANNING.md"},
	{Slug: "storage", Title: "Хранилище и S3", File: "STORAGE.md", TitleEn: "Storage and S3", FileEn: "en/STORAGE.md"},
	{Slug: "about", Title: "О проекте", File: "ABOUT.md", TitleEn: "About", FileEn: "en/ABOUT.md"},
}

// Lookup returns the page with the given slug and its Russian Markdown content.
func Lookup(slug string) (Page, []byte, bool) {
	return lookupIn(FS, Pages, slug, LangRu)
}

// LookupLang returns the page with the given slug and its Markdown content in
// the given language. For "en" it returns the English file, falling back to
// the Russian one when the translation is missing; any other lang is Russian.
func LookupLang(slug, lang string) (Page, []byte, bool) {
	return lookupIn(FS, Pages, slug, lang)
}

func lookupIn(fsys fs.FS, pages []Page, slug, lang string) (Page, []byte, bool) {
	for _, p := range pages {
		if p.Slug != slug {
			continue
		}
		if NormalizeLang(lang) == LangEn && p.FileEn != "" {
			if b, err := fs.ReadFile(fsys, p.FileEn); err == nil {
				return p, b, true
			}
		}
		b, err := fs.ReadFile(fsys, p.File)
		if err != nil {
			return Page{}, nil, false
		}
		return p, b, true
	}
	return Page{}, nil, false
}

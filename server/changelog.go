/*
The MIT License (MIT)

Copyright (c) 2026 xenofex7
*/

package server

import (
	"encoding/json"
	"html"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var Changelog []byte

var (
	changelogRelease = regexp.MustCompile(`^## \[?v?(\d+\.\d+\.\d+)\]?(?:\s+-\s+(\d{4}-\d{2}-\d{2}))?\s*$`)
	changelogCode    = regexp.MustCompile("`([^`]+)`")
	changelogTones   = map[string]string{
		"added":   "changelog-added",
		"changed": "changelog-changed",
		"fixed":   "changelog-fixed",
	}
)

func changelogInline(text string) string {
	return changelogCode.ReplaceAllString(html.EscapeString(text), "<code>$1</code>")
}

func changelogDayLabel(release, today time.Time) string {
	days := int(today.Sub(release).Hours() / 24)
	switch {
	case days < 0:
		return ""
	case days == 0:
		return "today"
	case days == 1:
		return "yesterday"
	case days < 7:
		return countLabel(days, "day") + " ago"
	case days < 35:
		return countLabel(days/7, "week") + " ago"
	case days < 365:
		return countLabel(days/30, "month") + " ago"
	}
	return countLabel(days/365, "year") + " ago"
}

func changelogHeading(version, date string, today time.Time) string {
	out := "v" + version
	released, err := time.Parse("2006-01-02", date)
	if err != nil {
		return out
	}
	when := released.Format("Monday, 2 January 2006")
	if ago := changelogDayLabel(released, today); ago != "" {
		when += " - " + ago
	}
	return out + ` <span class="changelog-date">(` + when + `)</span>`
}

func renderChangelog(md []byte, now time.Time) string {
	today, _ := time.Parse("2006-01-02", now.Format("2006-01-02"))
	var b strings.Builder
	inRelease, inList := false, false
	item := ""

	flushItem := func() {
		if item != "" {
			b.WriteString("<li>" + changelogInline(item) + "</li>")
			item = ""
		}
	}
	closeList := func() {
		flushItem()
		if inList {
			b.WriteString("</ul>")
			inList = false
		}
	}

	for _, line := range strings.Split(string(md), "\n") {
		text := strings.TrimSpace(line)
		if strings.HasPrefix(text, "## ") {
			closeList()
			m := changelogRelease.FindStringSubmatch(text)
			inRelease = m != nil
			if inRelease {
				b.WriteString(`<h3 class="changelog-release">` + changelogHeading(m[1], m[2], today) + "</h3>")
			}
			continue
		}
		if !inRelease {
			continue
		}
		switch {
		case text == "":
			closeList()
		case strings.HasPrefix(text, "### "):
			closeList()
			group := strings.TrimSpace(strings.TrimPrefix(text, "### "))
			tone := changelogTones[strings.ToLower(group)]
			b.WriteString(`<p class="` + strings.TrimSpace("changelog-group "+tone) + `">` + html.EscapeString(group) + "</p>")
		case strings.HasPrefix(text, "- ") || strings.HasPrefix(text, "* "):
			flushItem()
			if !inList {
				b.WriteString(`<ul class="changelog-list">`)
				inList = true
			}
			item = text[2:]
		case item != "" && line != text:
			item += " " + text
		default:
			closeList()
			b.WriteString(`<p class="changelog-note">` + changelogInline(text) + "</p>")
		}
	}
	closeList()
	return b.String()
}

func (s *Server) changelogHandler(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.sessionForRequest(r); !ok {
		http.Error(w, "Not authorized", http.StatusUnauthorized)
		return
	}
	if len(Changelog) == 0 {
		http.Error(w, "changelog not embedded", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, max-age=300")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"version": BuildVersion,
		"html":    renderChangelog(Changelog, time.Now()),
	})
}

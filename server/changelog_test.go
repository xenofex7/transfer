/*
The MIT License (MIT)

Copyright (c) 2026 xenofex7
*/

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestChangelogRequiresSession(t *testing.T) {
	Changelog = []byte("# Changelog\n")
	s := &Server{sessions: newSessionStore(time.Hour, 24*time.Hour)}
	pending, _ := s.sessions.Create("alice", true)
	full, _ := s.sessions.Create("alice", false)

	cases := []struct {
		name   string
		cookie string
		want   int
	}{
		{"anonymous", "", http.StatusUnauthorized},
		{"pending MFA", pending.ID, http.StatusUnauthorized},
		{"signed in", full.ID, http.StatusOK},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/changelog.json", nil)
		if c.cookie != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: c.cookie})
		}
		rec := httptest.NewRecorder()
		s.changelogHandler(rec, req)
		if rec.Code != c.want {
			t.Fatalf("%s: expected %d, got %d", c.name, c.want, rec.Code)
		}
	}
}

func TestRenderChangelog(t *testing.T) {
	md := []byte("# Changelog\n\nIntro text.\n\n## [Unreleased]\n\n- hidden\n\n## [1.2.0] - 2026-12-03\n\n### Added\n- New `flag` <b>\n  continued here\n\n### Removed\n- Old thing\n\n## [1.1.0] - 2026-11-12\n\n### Fixed\n- Bug\n")
	got := renderChangelog(md, time.Date(2026, 12, 3, 22, 0, 0, 0, time.UTC))
	for _, want := range []string{
		`<h3 class="changelog-release">v1.2.0 <span class="changelog-date">(Thursday, 3 December 2026 - today)</span></h3>`,
		`<p class="changelog-group changelog-added">Added</p>`,
		`<li>New <code>flag</code> &lt;b&gt; continued here</li>`,
		`<p class="changelog-group">Removed</p>`,
		`(Thursday, 12 November 2026 - 3 weeks ago)`,
		`<p class="changelog-group changelog-fixed">Fixed</p>`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"Intro text", "hidden", "Unreleased"} {
		if strings.Contains(got, unwanted) {
			t.Fatalf("unexpected %q in\n%s", unwanted, got)
		}
	}
}

func TestChangelogDayLabel(t *testing.T) {
	today := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	cases := map[int]string{0: "today", 1: "yesterday", 3: "3 days ago", 7: "1 week ago", 20: "2 weeks ago", 40: "1 month ago", 400: "1 year ago", -1: ""}
	for days, want := range cases {
		if got := changelogDayLabel(today.AddDate(0, 0, -days), today); got != want {
			t.Fatalf("%d days: got %q, want %q", days, got, want)
		}
	}
}

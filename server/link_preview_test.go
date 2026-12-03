package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

var ogTagPattern = regexp.MustCompile(`<meta (?:property="og:|name="twitter:)[^>]*>`)

func previewTags(t *testing.T, s *Server, token, name string) string {
	t.Helper()
	req := httptest.NewRequest("GET", "http://drop.example.com/"+token+"/"+name, nil)
	req.Header.Set("Accept", "text/html")
	req = mux.SetURLVars(req, map[string]string{"token": token, "filename": name})
	rec := httptest.NewRecorder()
	s.previewHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: expected 200, got %d", rec.Code)
	}
	return strings.Join(ogTagPattern.FindAllString(rec.Body.String(), -1), "\n")
}

func TestDownloadPreviewTagsDescribeFileWithoutCountingDownload(t *testing.T) {
	s, store := adminTestServer(t)
	seedFile(t, store, "tok456", "report.pdf", "fake-pdf", metadata{ContentType: "application/pdf", MaxDownloads: 1})

	tags := previewTags(t, s, "tok456", "report.pdf")
	for _, want := range []string{
		`property="og:title" content="report.pdf"`,
		`property="og:description" content="8 B · application/pdf"`,
		`property="og:site_name" content="drop.example.com"`,
		`property="og:url" content="http://drop.example.com/tok456/report.pdf"`,
		`property="og:image" content="http://drop.example.com/images/logo.png?v=`,
		`name="twitter:card" content="summary"`,
	} {
		if !strings.Contains(tags, want) {
			t.Errorf("missing %s in:\n%s", want, tags)
		}
	}

	m, err := s.checkMetadata(context.Background(), "tok456", "report.pdf", false)
	if err != nil || m.Downloads != 0 {
		t.Fatalf("preview must not count a download: downloads=%d err=%v", m.Downloads, err)
	}
}

func TestLockedPreviewTagsHideFileDetails(t *testing.T) {
	s, _ := seedProtected(t)

	tags := previewTags(t, s, "tok123", "doc.txt")
	if !strings.Contains(tags, `property="og:title" content="Password-protected file"`) {
		t.Errorf("expected generic title in:\n%s", tags)
	}
	for _, leak := range []string{"doc.txt", "text/plain", "og:url"} {
		if strings.Contains(tags, leak) {
			t.Errorf("locked preview tags leak %q:\n%s", leak, tags)
		}
	}
}

func TestLinkPreviewBotsGetPreviewInsteadOfFile(t *testing.T) {
	const slack = "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)"
	cases := []struct {
		name, path, accept, userAgent, referer string
		want                                   bool
	}{
		{"bot without html accept", "/tok/a.pdf", "*/*", slack, "", true},
		{"bot on direct link", "/get/tok/a.pdf", "*/*", "WhatsApp/2.23.20.0", "", true},
		{"bot on inline link", "/inline/tok/a.png", "", "TelegramBot (like TwitterBot)", "", true},
		{"bot ua with referer", "/get/tok/a.pdf", "*/*", "WhatsApp/2.23.20.0", "https://host.example/tok/a.pdf", false},
		{"curl", "/tok/a.pdf", "*/*", "curl/8.7.1", "", false},
		{"browser download button", "/get/tok/a.pdf", "text/html", "Mozilla/5.0", "https://host.example/tok/a.pdf", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest("GET", "https://host.example"+tc.path, nil)
		req.Header.Set("Accept", tc.accept)
		req.Header.Set("User-Agent", tc.userAgent)
		if tc.referer != "" {
			req.Header.Set("Referer", tc.referer)
		}
		matcher := linkPreviewRequested
		if !strings.Contains(tc.path, "/get/") && !strings.Contains(tc.path, "/inline/") {
			matcher = previewRequested
		}
		if got := matcher(req, nil); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

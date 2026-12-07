package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dutchcoders/transfer.sh/server/storage"
	"github.com/gorilla/mux"
)

// adminTestServer wires up just enough of Server for the admin handler to
// run end-to-end against a real LocalStorage in a temp dir.
func adminTestServer(t *testing.T) (*Server, *storage.LocalStorage) {
	t.Helper()
	loadEmbeddedTemplates(nil)
	store, err := storage.NewLocalStorage(t.TempDir(), log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	return &Server{
		storage:           store,
		logger:            log.New(io.Discard, "", 0),
		randomTokenLength: 6,
	}, store
}

// seedFile writes a file plus its accompanying .metadata next to it via the
// real storage backend. Returns the metadata used.
func seedFile(t *testing.T, store *storage.LocalStorage, token, name, content string, m metadata) {
	t.Helper()
	ctx := context.Background()
	if err := store.Put(ctx, token, name, strings.NewReader(content), m.ContentType, uint64(len(content))); err != nil {
		t.Fatalf("Put %s: %v", name, err)
	}
	buf := &bytes.Buffer{}
	if err := json.NewEncoder(buf).Encode(m); err != nil {
		t.Fatalf("encode metadata: %v", err)
	}
	if err := store.Put(ctx, token, name+".metadata", buf, "text/json", uint64(buf.Len())); err != nil {
		t.Fatalf("Put metadata: %v", err)
	}
}

func TestAdminFilesHandlerListsUploadedFiles(t *testing.T) {
	srv, store := adminTestServer(t)

	seedFile(t, store, "AAA111", "report.pdf", "fake-pdf", metadata{
		ContentType:   "application/pdf",
		Downloads:     2,
		MaxDownloads:  10,
		MaxDate:       time.Now().Add(72 * time.Hour),
		DeletionToken: "DEL-123",
	})
	seedFile(t, store, "BBB222", "image.png", "fake-png", metadata{
		ContentType:   "image/png",
		Downloads:     0,
		MaxDownloads:  -1,
		DeletionToken: "DEL-456",
	})

	req := httptest.NewRequest(http.MethodGet, "/admin/files", nil)
	req = mux.SetURLVars(req, nil)
	rec := httptest.NewRecorder()
	srv.adminFilesHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"report.pdf",
		"image.png",
		"AAA111",
		"BBB222",
		"DEL-123",
		"DEL-456",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
}

func TestAdminFilesHandlerEmpty(t *testing.T) {
	srv, _ := adminTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/admin/files", nil)
	rec := httptest.NewRecorder()
	srv.adminFilesHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200; body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "No files yet") {
		t.Error("empty state did not render the 'No files yet' message")
	}
}

func TestAgoLabel(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		t    time.Time
		want string
	}{
		{"never", time.Time{}, "never"},
		{"just now", now.Add(-30 * time.Second), "just now"},
		{"one minute", now.Add(-90 * time.Second), "1 minute ago"},
		{"5 minutes", now.Add(-5 * time.Minute), "5 minutes ago"},
		{"3 hours", now.Add(-3 * time.Hour), "3 hours ago"},
		{"2 days", now.Add(-48 * time.Hour), "2 days ago"},
		{"older than a week", time.Date(2026, 1, 2, 10, 0, 0, 0, time.Local), "02.01.2026"},
	}
	for _, c := range cases {
		if got := agoLabel(c.t); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestExpiresLabel(t *testing.T) {
	cases := []struct {
		name string
		m    metadata
		want string
	}{
		{"zero MaxDate falls through to default", metadata{}, "server default"},
		{"already expired", metadata{MaxDate: time.Now().Add(-time.Hour)}, "expired"},
		{"under one hour", metadata{MaxDate: time.Now().Add(30*time.Minute + 30*time.Second)}, "in 30 minutes"},
		{"one day", metadata{MaxDate: time.Now().Add(36 * time.Hour)}, "in 1 day"},
	}
	for _, c := range cases {
		if got := expiresLabel(c.m); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAdminSecretsHandlerListsAndDeletes(t *testing.T) {
	s, _ := adminTestServer(t)
	s.secrets = newTestSecretStore(t)
	if err := s.secrets.Create("secretaaaa", testRecord(time.Hour)); err != nil {
		t.Fatalf("Create: %v", err)
	}

	rec := httptest.NewRecorder()
	s.adminSecretsHandler(rec, httptest.NewRequest("GET", "/admin/secrets", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "secretaa") {
		t.Fatal("GET: secret id missing from the page")
	}

	sess := startTestSession(t, s, "alice")
	req := sessionPost("/admin/secrets/secretaaaa/delete", url.Values{"csrf": {csrfTokenFor(sess.ID)}}, sess)
	req = mux.SetURLVars(req, map[string]string{"id": "secretaaaa"})
	rec = httptest.NewRecorder()
	s.adminSecretsDeleteHandler(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST: expected 303, got %d", rec.Code)
	}
	if s.secrets.Peek("secretaaaa") {
		t.Fatal("secret still present after admin delete")
	}
}

func TestPreviewHandlerRendersTextWithoutPadding(t *testing.T) {
	s, store := adminTestServer(t)
	seedFile(t, store, "tok", "note.txt", "hello preview", metadata{
		ContentType:  "text/plain",
		MaxDownloads: -1,
		MaxDate:      time.Now().Add(time.Hour),
	})

	req := mux.SetURLVars(httptest.NewRequest("GET", "/tok/note.txt", nil), map[string]string{"token": "tok", "filename": "note.txt"})
	rec := httptest.NewRecorder()
	s.previewHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<pre>hello preview</pre>") {
		t.Fatalf("preview missing exact text content")
	}
	if strings.Contains(body, "\x00") {
		t.Fatalf("preview contains NUL padding")
	}
}

func TestAdminFilesHandlerListsEmptyFile(t *testing.T) {
	srv, store := adminTestServer(t)
	seedFile(t, store, "CCC333", "empty.txt", "", metadata{ContentType: "text/plain", MaxDownloads: -1})

	rec := httptest.NewRecorder()
	srv.adminFilesHandler(rec, httptest.NewRequest(http.MethodGet, "/admin/files", nil))

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "empty.txt") {
		t.Fatalf("status %d, want 200 listing empty.txt", rec.Code)
	}
}

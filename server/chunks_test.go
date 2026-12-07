package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/gorilla/mux"
)

func chunkTestServer(t *testing.T) *Server {
	t.Helper()
	s, _ := adminTestServer(t)
	s.tempPath = t.TempDir()
	return s
}

func asUser(r *http.Request, user string) *http.Request {
	if user == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), authContextKey{}, user))
}

func startChunks(t *testing.T, s *Server, user string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	s.chunkStartHandler(rec, asUser(httptest.NewRequest("POST", "/upload-chunks", nil), user))
	if rec.Code != http.StatusCreated {
		t.Fatalf("start: got %d", rec.Code)
	}
	return rec.Body.String()
}

func appendChunk(s *Server, user, id string, offset int, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("PUT", "/upload-chunks/"+id, strings.NewReader(body))
	r.Header.Set(uploadOffset, strconv.Itoa(offset))
	r = mux.SetURLVars(asUser(r, user), map[string]string{"id": id})
	rec := httptest.NewRecorder()
	s.chunkAppendHandler(rec, r)
	return rec
}

func finishChunks(s *Server, user, id, filename string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/upload-chunks/"+id+"/"+filename, nil)
	r = mux.SetURLVars(asUser(r, user), map[string]string{"id": id, "filename": filename})
	rec := httptest.NewRecorder()
	s.chunkFinishHandler(rec, r)
	return rec
}

func TestChunkedUploadAssemblesFile(t *testing.T) {
	s := chunkTestServer(t)
	id := startChunks(t, s, "dev")

	if rec := appendChunk(s, "dev", id, 0, "hello "); rec.Code != http.StatusNoContent || rec.Header().Get(uploadOffset) != "6" {
		t.Fatalf("first chunk: got %d offset %q", rec.Code, rec.Header().Get(uploadOffset))
	}
	if rec := appendChunk(s, "dev", id, 0, "hello "); rec.Code != http.StatusConflict || rec.Header().Get(uploadOffset) != "6" {
		t.Fatalf("repeated chunk: got %d offset %q, want 409 and 6", rec.Code, rec.Header().Get(uploadOffset))
	}
	if rec := appendChunk(s, "dev", id, 6, "world"); rec.Code != http.StatusNoContent {
		t.Fatalf("second chunk: got %d", rec.Code)
	}
	if rec := finishChunks(s, "pascal", id, "a.txt"); rec.Code != http.StatusNotFound {
		t.Fatalf("finish by other user: got %d, want 404", rec.Code)
	}

	rec := finishChunks(s, "dev", id, "a.txt")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Url-Delete") == "" {
		t.Fatalf("finish: got %d %q", rec.Code, rec.Body.String())
	}
	u, err := url.Parse(rec.Body.String())
	if err != nil {
		t.Fatalf("parse URL %q: %v", rec.Body.String(), err)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	rc, _, err := s.storage.Get(context.Background(), parts[0], parts[1], nil)
	if err != nil {
		t.Fatalf("stored file: %v", err)
	}
	defer func() { _ = rc.Close() }()
	if got, _ := io.ReadAll(rc); string(got) != "hello world" {
		t.Fatalf("stored content %q, want %q", got, "hello world")
	}

	if rec := finishChunks(s, "dev", id, "a.txt"); rec.Code != http.StatusNotFound {
		t.Fatalf("second finish: got %d, want 404", rec.Code)
	}
	if left, _ := os.ReadDir(s.tempPath); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestChunkedUploadEnforcesMaxSize(t *testing.T) {
	s := chunkTestServer(t)
	s.maxUploadSize = 8
	id := startChunks(t, s, "dev")

	if rec := appendChunk(s, "dev", id, 0, "12345"); rec.Code != http.StatusNoContent {
		t.Fatalf("first chunk: got %d", rec.Code)
	}
	if rec := appendChunk(s, "dev", id, 5, "6789"); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunk past limit: got %d, want 413", rec.Code)
	}
	if rec := appendChunk(s, "dev", id, 5, "678"); rec.Code != http.StatusNoContent || rec.Header().Get(uploadOffset) != "8" {
		t.Fatalf("chunk up to limit: got %d offset %q", rec.Code, rec.Header().Get(uploadOffset))
	}
}

func TestChunkedUploadPurgesStaleUploads(t *testing.T) {
	s := chunkTestServer(t)
	stale := startChunks(t, s, "dev")
	s.chunks.uploads[stale].lastSeen = time.Now().Add(-2 * chunkIdleLimit)
	fresh := startChunks(t, s, "dev")

	if rec := appendChunk(s, "dev", stale, 0, "x"); rec.Code != http.StatusNotFound {
		t.Fatalf("stale upload: got %d, want 404", rec.Code)
	}
	if rec := appendChunk(s, "dev", fresh, 0, "x"); rec.Code != http.StatusNoContent {
		t.Fatalf("fresh upload: got %d", rec.Code)
	}
	if left, _ := os.ReadDir(s.tempPath); len(left) != 1 {
		t.Fatalf("temp files: got %d, want 1", len(left))
	}
}

func TestFailedUploadLeavesNothingBehind(t *testing.T) {
	s := chunkTestServer(t)
	body := io.MultiReader(strings.NewReader("x"), iotest.ErrReader(io.ErrUnexpectedEOF))
	r := httptest.NewRequest("PUT", "/probe.txt", body)
	r.ContentLength = 50_000_000
	r = mux.SetURLVars(r, map[string]string{"filename": "probe.txt"})
	rec := httptest.NewRecorder()
	s.putHandler(rec, r)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", rec.Code)
	}
	if entries, err := s.storage.List(context.Background()); err != nil || len(entries) != 0 {
		t.Fatalf("storage after failed upload: %d entries, err %v", len(entries), err)
	}
}

/*
The MIT License (MIT)

Copyright (c) 2026 xenofex7
*/

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"
)

// adminFileRow is the per-file row rendered in the admin file list.
type adminFileRow struct {
	Token             string
	Filename          string
	ContentType       string
	Size              int64
	SizeHuman         string
	UploadedAt        time.Time
	UploadedHuman     string
	Downloads         int
	MaxDownloads      int
	LastDownloadedAt  time.Time
	LastDownloadHuman string
	ExpiresAt         time.Time
	ExpiresHuman      string
	URL               string
	DeleteURL         string
	Expired           bool
	Uploader          string
	Protected         bool
}

const recentDeletionsVisible = 5

// adminFilesData is the template context for admin.html.
type adminFilesData struct {
	Hostname    string
	CurrentUser string
	CSRFToken   string
	Rows        []adminFileRow
	Total         int
	Recent        []adminDeletion
	RecentVisible int
	RecentMore    int
}

// adminDeletion is a single past deletion rendered in the dashboard.
type adminDeletion struct {
	Filename   string
	Token      string
	DeletedAt  time.Time
	DeletedAgo string
	Downloads  int
	Size       int64
	SizeHuman  string
	User       string
}

func (s *Server) adminFilesHandler(w http.ResponseWriter, r *http.Request) {
	entries, err := s.storage.List(r.Context())
	if err != nil {
		s.logger.Printf("admin: storage.List: %v", err)
		http.Error(w, "Could not list files", http.StatusInternalServerError)
		return
	}

	rows := make([]adminFileRow, 0, len(entries))
	for _, e := range entries {
		row := adminFileRow{
			Token:         e.Token,
			Filename:      e.Filename,
			Size:          e.Size,
			SizeHuman:     formatSize(e.Size),
			UploadedAt:    e.UploadedAt,
			UploadedHuman: agoLabel(e.UploadedAt),
		}

		var meta metadata
		if len(e.Metadata) > 0 {
			if err := json.Unmarshal(e.Metadata, &meta); err == nil {
				row.ContentType, _, _ = strings.Cut(meta.ContentType, ";")
				row.Downloads = meta.Downloads
				row.MaxDownloads = meta.MaxDownloads
				row.ExpiresAt = meta.MaxDate
				row.ExpiresHuman = expiresLabel(meta)
				row.Expired = !meta.MaxDate.IsZero() && time.Now().After(meta.MaxDate)
				row.LastDownloadedAt = meta.LastDownloadedAt
				row.LastDownloadHuman = agoLabel(meta.LastDownloadedAt)
				row.Uploader = meta.Uploader
				row.Protected = meta.PasswordHash != ""

				escFilename := url.PathEscape(e.Filename)
				rel, _ := url.Parse(path.Join(s.proxyPath, e.Token, escFilename))
				del, _ := url.Parse(path.Join(s.proxyPath, e.Token, escFilename, meta.DeletionToken))
				row.URL = resolveURL(r, rel, s.proxyPort)
				row.DeleteURL = resolveURL(r, del, s.proxyPort)
			}
		}

		rows = append(rows, row)
	}

	// Newest first - List already sorts but be defensive in case of clock skew.
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].UploadedAt.After(rows[j].UploadedAt) })

	data := adminFilesData{
		Hostname:    getURL(r, s.proxyPort).Host,
		CurrentUser: currentUserFromRequest(r),
		Rows:        rows,
		Total:       len(rows),
		Recent:      s.recentDeletions(),
	}
	data.RecentVisible = recentDeletionsVisible
	data.RecentMore = max(0, len(data.Recent)-recentDeletionsVisible)
	if sess, ok := s.sessionForRequest(r); ok {
		data.CSRFToken = csrfTokenFor(sess.ID)
	}

	w.Header().Set("Cache-Control", "no-store")
	if err := htmlTemplates.ExecuteTemplate(w, "admin.html", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func expiresLabel(m metadata) string {
	if m.MaxDate.IsZero() {
		return "server default"
	}
	return untilLabel(m.MaxDate)
}

// recentDeletions returns up to 50 of the most recent deletions, newest
// first. Silently returns nil if no log is configured or reading fails.
func (s *Server) recentDeletions() []adminDeletion {
	if s.deletions == nil {
		return nil
	}
	records, err := s.deletions.Recent(50)
	if err != nil {
		if s.logger != nil {
			s.logger.Printf("admin: deletions.Recent: %v", err)
		}
		return nil
	}
	if len(records) == 0 {
		return nil
	}
	out := make([]adminDeletion, 0, len(records))
	for _, r := range records {
		out = append(out, adminDeletion{
			Filename:   r.Filename,
			Token:      r.Token,
			DeletedAt:  r.DeletedAt,
			DeletedAgo: agoLabel(r.DeletedAt),
			Downloads:  r.Downloads,
			Size:       r.Size,
			SizeHuman:  formatSize(r.Size),
			User:       r.User,
		})
	}
	return out
}

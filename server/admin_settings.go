/*
The MIT License (MIT)

Copyright (c) 2026 xenofex7
*/

package server

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/gorilla/mux"
)

// adminSettingsData is the template context for settings.html.
type adminSettingsData struct {
	Tab             string
	Hostname        string
	CurrentUser     string
	CSRFToken       string
	Tagline         string
	EmailContact    string
	PrivacyURL      string
	Theme           string
	HasLogo         bool
	HasFavicon      bool
	BrandingEnabled bool

	// HeartbeatActive is the resolved on/off state. HeartbeatSource is
	// "default", "settings" or "env" for the small label shown next to
	// the toggle. HeartbeatLocked is true when an env override pins the
	// state and the UI toggle is read-only.
	HeartbeatActive bool
	HeartbeatSource string
	HeartbeatLocked bool

	// Flash + FlashError are one-shot messages surfaced via toast on the
	// next GET render. They come from the settings_flash_* cookies that
	// flashAndRedirect sets after a successful POST or upload.
	Flash      string
	FlashError string
}

func (s *Server) adminSettingsGetHandler(w http.ResponseWriter, r *http.Request) {
	cfg := s.settings.Get()
	data := s.settingsData(r, cfg)
	if c, err := r.Cookie("settings_flash_ok"); err == nil && c.Value != "" {
		data.Flash = c.Value
		http.SetCookie(w, &http.Cookie{Name: "settings_flash_ok", Value: "", Path: "/admin/settings", MaxAge: -1})
	}
	if c, err := r.Cookie("settings_flash_err"); err == nil && c.Value != "" {
		data.FlashError = c.Value
		http.SetCookie(w, &http.Cookie{Name: "settings_flash_err", Value: "", Path: "/admin/settings", MaxAge: -1})
	}
	s.renderSettings(w, r, data)
}

func (s *Server) adminSettingsPostHandler(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.flashAndRedirect(w, r, "The form could not be read, reload the page and try again", true)
		return
	}
	if !s.sessionCSRFValid(r) {
		s.flashAndRedirect(w, r, invalidFormToken, true)
		return
	}

	var next Settings
	if r.PostForm.Get("reset") != "" {
		next = Settings{Tagline: DefaultTagline, EmailContact: "", Theme: DefaultTheme}
	} else {
		next.Tagline = strings.TrimSpace(r.PostForm.Get("tagline"))
		next.EmailContact = strings.TrimSpace(r.PostForm.Get("email_contact"))
		next.PrivacyURL = strings.TrimSpace(r.PostForm.Get("privacy_url"))
		next.Theme = strings.TrimSpace(r.PostForm.Get("theme"))
		if !ValidThemes[next.Theme] {
			next.Theme = DefaultTheme
		}
	}
	next.HeartbeatEnabled = s.settings.Get().HeartbeatEnabled

	if len(next.Tagline) > 200 || len(next.EmailContact) > 200 || len(next.PrivacyURL) > 200 {
		s.flashAndRedirect(w, r, "Values must be 200 characters or fewer, shorten the field and save again", true)
		return
	}
	if next.EmailContact != "" && !validContact(next.EmailContact) {
		s.flashAndRedirect(w, r, "Contact must be an email address or an https:// link", true)
		return
	}
	if next.PrivacyURL != "" && !validHTTPSURL(next.PrivacyURL) {
		s.flashAndRedirect(w, r, "Privacy policy must be an https:// link", true)
		return
	}

	if err := s.settings.Set(next); err != nil {
		s.logger.Printf("admin: settings.Set: %v", err)
		s.flashAndRedirect(w, r, "Saving settings failed: "+err.Error(), true)
		return
	}

	if r.PostForm.Get("reset") != "" {
		s.flashAndRedirect(w, r, "Settings reset to defaults", false)
	} else {
		s.flashAndRedirect(w, r, "Settings saved", false)
	}
}

func (s *Server) renderSettings(w http.ResponseWriter, _ *http.Request, data adminSettingsData) {
	w.Header().Set("Cache-Control", "no-store")
	if err := htmlTemplates.ExecuteTemplate(w, "settings.html", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// settingsData centralises the template-context construction so every code
// path renders the same hostname / branding-state info.
func (s *Server) settingsData(r *http.Request, cfg Settings) adminSettingsData {
	d := adminSettingsData{
		Hostname:        getURL(r, s.proxyPort).Host,
		CurrentUser:     currentUserFromRequest(r),
		Tagline:         cfg.Tagline,
		EmailContact:    cfg.EmailContact,
		PrivacyURL:      cfg.PrivacyURL,
		Theme:           cfg.Theme,
		BrandingEnabled: s.branding != nil && s.brandingDir != "",
	}
	if sess, ok := s.sessionForRequest(r); ok {
		d.CSRFToken = csrfTokenFor(sess.ID)
	}
	if s.branding != nil {
		d.HasLogo = s.branding.Get(BrandingLogo).exists
		d.HasFavicon = s.branding.Get(BrandingFavicon).exists
	}
	d.HeartbeatActive, d.HeartbeatSource = s.HeartbeatActive()
	d.HeartbeatLocked = s.umamiHeartbeatOverride != HeartbeatOverrideUnset
	d.Tab = "general"
	switch tab := r.URL.Query().Get("tab"); {
	case tab == "heartbeat", tab == "branding" && d.BrandingEnabled:
		d.Tab = tab
	}
	return d
}

// adminHeartbeatHandler flips the persisted on/off toggle for the
// anonymous instance heartbeat. Refuses to write when an env override
// is active (the UI shows the toggle as locked in that case anyway).
func (s *Server) adminHeartbeatHandler(w http.ResponseWriter, r *http.Request) {
	if s.settings == nil {
		s.flashAndRedirect(w, r, "Settings store is not configured, check the server log", true)
		return
	}
	if s.umamiHeartbeatOverride != HeartbeatOverrideUnset {
		s.flashAndRedirect(w, r, "Heartbeat is set by UMAMI_HEARTBEAT, unset it to change it here", true)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.flashAndRedirect(w, r, "The form could not be read, reload the page and try again", true)
		return
	}
	if !s.sessionCSRFValid(r) {
		s.flashAndRedirect(w, r, invalidFormToken, true)
		return
	}
	want := strings.ToLower(strings.TrimSpace(r.PostForm.Get("enabled")))
	val := want == "true" || want == "on" || want == "1"

	cur := s.settings.Get()
	cur.HeartbeatEnabled = &val
	if err := s.settings.Set(cur); err != nil {
		s.logger.Printf("admin: heartbeat toggle: %v", err)
		s.flashAndRedirect(w, r, "Saving heartbeat setting failed: "+err.Error(), true)
		return
	}
	if val {
		s.flashAndRedirect(w, r, "Anonymous heartbeat enabled", false)
	} else {
		s.flashAndRedirect(w, r, "Anonymous heartbeat disabled", false)
	}
}

// adminHeartbeatPayloadHandler returns the JSON the server would POST
// for a heartbeat. Pure transparency: no IPs, no hostname, no usage,
// just the website-id and the running version.
func (s *Server) adminHeartbeatPayloadHandler(w http.ResponseWriter, _ *http.Request) {
	_, id := s.heartbeatTarget()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(heartbeatPayload(id)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// adminBrandingUploadHandler accepts a multipart upload of a single image
// for the given slot, validates extension and size via brandingStore.Save,
// then redirects back to the settings page with a flash result.
func (s *Server) adminBrandingUploadHandler(w http.ResponseWriter, r *http.Request) {
	slot := BrandingSlot(mux.Vars(r)["slot"])
	if s.branding == nil || s.brandingDir == "" {
		s.flashAndRedirect(w, r, "Branding storage is not configured, check the server log", true)
		return
	}

	if err := r.ParseMultipartForm(MaxBrandingBytes + 1<<10); err != nil {
		s.flashAndRedirect(w, r, "Upload could not be read: "+err.Error(), true)
		return
	}
	if !s.sessionCSRFValid(r) {
		s.flashAndRedirect(w, r, invalidFormToken, true)
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		s.flashAndRedirect(w, r, "No file in upload, choose a file first", true)
		return
	}
	defer func() { _ = file.Close() }()

	ext := strings.ToLower(filepath.Ext(header.Filename))
	if err := s.branding.Save(slot, ext, file); err != nil {
		s.flashAndRedirect(w, r, err.Error(), true)
		return
	}
	s.flashAndRedirect(w, r, strings.Title(string(slot))+" updated", false) //nolint:staticcheck // strings.Title is fine for ASCII slot names
}

// adminBrandingDeleteHandler removes the custom file for slot, restoring
// the embedded fallback.
func (s *Server) adminBrandingDeleteHandler(w http.ResponseWriter, r *http.Request) {
	slot := BrandingSlot(mux.Vars(r)["slot"])
	if s.branding == nil {
		http.Error(w, "branding store not configured", http.StatusServiceUnavailable)
		return
	}
	if err := s.branding.Delete(slot); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// flashAndRedirect sets a one-shot cookie the GET handler reads to surface
// success/error messages as toasts, then redirects back to /admin/settings.
func (s *Server) flashAndRedirect(w http.ResponseWriter, r *http.Request, msg string, isError bool) {
	name := "settings_flash_ok"
	if isError {
		name = "settings_flash_err"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    msg,
		Path:     "/admin/settings",
		MaxAge:   30,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, settingsTabURL(r), http.StatusSeeOther)
}

func settingsTabURL(r *http.Request) string {
	switch {
	case strings.HasPrefix(r.URL.Path, "/admin/settings/heartbeat"):
		return "/admin/settings?tab=heartbeat"
	case strings.HasPrefix(r.URL.Path, "/admin/branding"):
		return "/admin/settings?tab=branding"
	}
	return "/admin/settings"
}

func validContact(contact string) bool {
	if strings.HasPrefix(contact, "https://") {
		return validHTTPSURL(contact)
	}
	_, err := mail.ParseAddress(contact)
	return err == nil
}

func validHTTPSURL(link string) bool {
	u, err := url.Parse(link)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

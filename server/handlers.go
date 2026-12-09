/*
The MIT License (MIT)

Copyright (c) 2014-2017 DutchCoders [https://github.com/dutchcoders/]
Copyright (c) 2018-2020 Andrea Spacca.
Copyright (c) 2020- Andrea Spacca and Stefan Benten.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"html"
	htmlTemplate "html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	textTemplate "text/template"
	"time"
	"unicode"

	"github.com/dutchcoders/transfer.sh/server/storage"
	"github.com/dutchcoders/transfer.sh/web"
	"github.com/gorilla/mux"
	"github.com/microcosm-cc/bluemonday"
	blackfriday "github.com/russross/blackfriday/v2"
	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/net/idna"
	"golang.org/x/text/runes"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"
)

const getPathPart = "get"

var (
	htmlTemplates = initHTMLTemplates()
	textTemplates = initTextTemplates()
)

// BuildVersion is set by cmd at startup from the same ldflags-injected
// constant that powers the CLI's --version. Templates surface it via the
// build_version helper so the footer can show "v1.1.1" or similar.
var BuildVersion = "dev"

func initTextTemplates() *textTemplate.Template {
	templateMap := textTemplate.FuncMap{"format": formatNumber}

	// Templates with functions available to them
	var templates = textTemplate.New("").Funcs(templateMap)
	return templates
}

func initHTMLTemplates() *htmlTemplate.Template {
	templateMap := htmlTemplate.FuncMap{
		"format":          formatNumber,
		"asset":           func(path string) string { return path + "?v=" + web.Version },
		"logo_url":        brandingLogoURL,
		"favicon_url":     brandingFaviconURL,
		"theme_default":   themeDefault,
		"theme_bootstrap": themeBootstrap,
		"build_version":   func() string { return BuildVersion },
		"contact_url":     contactURL,
		"privacy_url":     privacyURL,
		"umami_script":    func() htmlTemplate.HTML { return htmlTemplate.HTML(umamiScript()) },
		"datetime":        dateTimeLabel,
		"ago":             agoLabel,
		"until":           untilLabel,
		"size":            contentSizeLabel,
		"tagline":         tagline,
		"shell": func(active, user, csrf string) map[string]string {
			return map[string]string{"Active": active, "User": user, "CSRF": csrf}
		},
		"link_preview": func(title, description, pageURL, webAddress, hostname string) map[string]string {
			return map[string]string{"Title": title, "Description": description, "URL": pageURL, "WebAddress": webAddress, "Hostname": hostname}
		},
		"absolute_url": absoluteURL,
	}

	// Templates with functions available to them
	var templates = htmlTemplate.New("").Funcs(templateMap)

	return templates
}

// brandingLogoURL is what the templates call. It reads the active branding
// store at request time so a fresh upload is reflected without a restart.
func brandingLogoURL() string {
	if b := activeBranding.Load(); b != nil {
		return b.LogoURL()
	}
	return "/images/logo.png?v=" + web.Version
}

func absoluteURL(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return b.ResolveReference(r).String()
}

func brandingFaviconURL() string {
	if b := activeBranding.Load(); b != nil {
		return b.FaviconURL()
	}
	return "/favicon.ico?v=" + web.Version
}

// themeDefault returns the operator-chosen initial theme used as a
// data-theme-default attr on <html>. The user's localStorage choice (set
// via the toggle) always wins client-side; this is only the first-visit
// fallback. Returns "system" when no settings store is wired.
func themeDefault() string {
	if s := activeSettings.Load(); s != nil {
		t := s.Get().Theme
		if t == "light" || t == "dark" || t == "system" {
			return t
		}
	}
	return DefaultTheme
}

// contactURL turns the operator-configured contact (an email address or an
// https:// link) into the footer "contact" href, read from the settings store
// so any page can render it without threading the value through its data.
func contactURL() string {
	s := activeSettings.Load()
	if s == nil {
		return ""
	}
	return contactHref(s.Get().EmailContact)
}

func tagline() string {
	s := activeSettings.Load()
	if s == nil {
		return DefaultTagline
	}
	return s.Get().Tagline
}

func contentSizeLabel(n uint64) string {
	if n == 0 {
		return "0 B"
	}
	return formatSize(int64(n))
}

func privacyURL() string {
	s := activeSettings.Load()
	if s == nil {
		return ""
	}
	return s.Get().PrivacyURL
}

func contactHref(contact string) string {
	if contact == "" || strings.HasPrefix(contact, "https://") {
		return contact
	}
	return "mailto:" + contact
}

// themeBootstrap returns the inline <script> tag rendered into every
// page's <head>. It runs synchronously before paint so the right theme
// is already applied on the first frame (no flash of wrong theme).
func themeBootstrap() htmlTemplate.HTML {
	return htmlTemplate.HTML("<script>" + themeBootstrapJS + "</script>")
}

const themeBootstrapJS = `(function(){var d=document.documentElement;if(location.hash==='#secret')d.dataset.tab='secret';var v=null;try{v=localStorage.getItem('transfersh_theme');}catch(e){}if(v!=='light'&&v!=='dark'&&v!=='system')v=d.getAttribute('data-theme-default')||'system';if(v==='light'||v==='dark')d.setAttribute('data-theme',v);})();`

var themeBootstrapHash = func() string {
	sum := sha256.Sum256([]byte(themeBootstrapJS))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}()

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("Approaching Neutral Zone, all systems normal and functioning."))
}

func canContainsXSS(contentType string) bool {
	switch {
	case strings.Contains(contentType, "cache-manifest"):
		fallthrough
	case strings.Contains(contentType, "html"):
		fallthrough
	case strings.Contains(contentType, "rdf"):
		fallthrough
	case strings.Contains(contentType, "vtt"):
		fallthrough
	case strings.Contains(contentType, "xml"):
		fallthrough
	case strings.Contains(contentType, "xsl"):
		return true
	case strings.Contains(contentType, "x-mixed-replace"):
		return true
	}

	return false
}

/* The preview handler will show a preview of the content for browsers (accept type text/html), and referer is not transfer */
func (s *Server) previewHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Range, Referer")

	vars := mux.Vars(r)

	token := vars["token"]
	filename := vars["filename"]

	metadata, err := s.checkMetadata(r.Context(), token, filename, false)

	if err != nil {
		s.logger.Printf("Error metadata: %s", err.Error())
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	if ok, throttled := s.passwordSatisfied(r, metadata, token, filename); !ok {
		if throttled {
			w.WriteHeader(http.StatusTooManyRequests)
			s.renderLockedPage(w, r, filename, tooManyAttempts)
			return
		}
		s.renderLockedPage(w, r, filename, "")
		return
	}

	contentType := metadata.ContentType
	contentLength, err := s.storage.Head(r.Context(), token, filename)
	if err != nil {
		http.Error(w, http.StatusText(404), 404)
		return
	}

	var templatePath string
	var content htmlTemplate.HTML

	switch {
	case strings.HasPrefix(contentType, "image/"):
		templatePath = "download.image.html"
	case strings.HasPrefix(contentType, "video/"):
		templatePath = "download.video.html"
	case strings.HasPrefix(contentType, "audio/"):
		templatePath = "download.audio.html"
	case strings.HasPrefix(contentType, "text/"):
		templatePath = "download.markdown.html"

		var reader io.ReadCloser
		if reader, _, err = s.storage.Get(r.Context(), token, filename, nil); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		defer storage.CloseCheck(reader)

		var data []byte
		if data, err = io.ReadAll(io.LimitReader(reader, _5M)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		if strings.HasPrefix(contentType, "text/x-markdown") || strings.HasPrefix(contentType, "text/markdown") {
			unsafe := blackfriday.Run(data)
			output := bluemonday.UGCPolicy().SanitizeBytes(unsafe)
			content = htmlTemplate.HTML(output)
		} else if strings.HasPrefix(contentType, "text/plain") {
			content = htmlTemplate.HTML(fmt.Sprintf("<pre>%s</pre>", html.EscapeString(string(data))))
		} else {
			templatePath = "download.sandbox.html"
		}

	default:
		templatePath = "download.html"
	}

	relativeURL, _ := url.Parse(path.Join(s.proxyPath, token, filename))
	resolvedURL := resolveURL(r, relativeURL, s.proxyPort)
	relativeURLGet, _ := url.Parse(path.Join(s.proxyPath, getPathPart, token, filename))
	resolvedURLGet := resolveURL(r, relativeURLGet, s.proxyPort)
	var png []byte
	png, err = qrcode.Encode(resolvedURL, qrcode.High, 150)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	qrCode := base64.StdEncoding.EncodeToString(png)

	hostname := getURL(r, s.proxyPort).Host
	webAddress := resolveWebAddress(r, s.proxyPath, s.proxyPort)

	data := struct {
		ContentType    string
		Content        htmlTemplate.HTML
		Filename       string
		URL            string
		URLGet         string
		URLRandomToken string
		Hostname       string
		WebAddress     string
		ContentLength  uint64
		GAKey          string
		UserVoiceKey   string
		QRCode         string
	}{
		contentType,
		content,
		filename,
		resolvedURL,
		resolvedURLGet,
		token,
		hostname,
		webAddress,
		contentLength,
		"",
		"",
		qrCode,
	}

	if err := htmlTemplates.ExecuteTemplate(w, templatePath, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

}

// this handler will output html or text, depending on the
// support of the client (Accept header).

func (s *Server) viewHandler(w http.ResponseWriter, r *http.Request) {
	// vars := mux.Vars(r)

	hostname := getURL(r, s.proxyPort).Host
	webAddress := resolveWebAddress(r, s.proxyPath, s.proxyPort)

	maxUploadSize := ""
	if s.maxUploadSize > 0 {
		maxUploadSize = formatSize(s.maxUploadSize)
	}

	purgeTime := ""
	if s.purgeDays > 0 {
		purgeTime = formatDurationDays(s.purgeDays)
	}

	currentUser := ""
	csrfToken := ""
	if sess, ok := s.sessionForRequest(r); ok {
		currentUser = sess.Username
		csrfToken = csrfTokenFor(sess.ID)
	}

	anonMaxSize := ""
	if s.anonMaxUploadSize > 0 {
		anonMaxSize = formatSize(s.anonMaxUploadSize)
	}
	maxDaysLimit := int(s.authUploadTTL.Hours() / 24)

	uploadLimitBytes := s.maxUploadSize
	if s.anonUploads && currentUser == "" {
		uploadLimitBytes = s.anonMaxUploadSize
	}
	uploadLimit := ""
	if uploadLimitBytes > 0 {
		uploadLimit = formatSize(uploadLimitBytes)
	}

	cfg := s.settings.Get()
	data := struct {
		Hostname      string
		WebAddress    string
		EmailContact  string
		Tagline       string
		Theme         string
		GAKey         string
		UserVoiceKey  string
		PurgeTime     string
		MaxUploadSize string
		SampleToken   string
		SampleToken2  string
		CurrentUser   string
		CSRFToken     string
		LoginEnabled  bool
		AnonUploads   bool
		AnonMaxSize   string
		AnonRetention string
		AuthRetention string
		MaxDaysLimit  int

		SecretsEnabled  bool
		SecretRetention string

		UploadLimitBytes int64
		UploadLimit      string
	}{
		hostname,
		webAddress,
		cfg.EmailContact,
		cfg.Tagline,
		cfg.Theme,
		"",
		"",
		purgeTime,
		maxUploadSize,
		token(s.randomTokenLength),
		token(s.randomTokenLength),
		currentUser,
		csrfToken,
		s.authHtpasswd != "" || (s.authUser != "" && s.authPass != ""),
		s.anonUploads,
		anonMaxSize,
		formatRetention(s.anonUploadTTL),
		formatRetention(s.authUploadTTL),
		maxDaysLimit,
		s.secrets != nil,
		formatRetention(secretTTLFor(currentUser)),
		uploadLimitBytes,
		uploadLimit,
	}

	w.Header().Set("Vary", "Accept")
	if acceptsHTML(r.Header) {
		if err := htmlTemplates.ExecuteTemplate(w, "index.html", data); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	} else {
		if err := textTemplates.ExecuteTemplate(w, "index.txt", data); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
}

func (s *Server) notFoundHandler(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, http.StatusText(404), 404)
}

func sanitize(fileName string) string {
	t := transform.Chain(
		norm.NFD,
		runes.Remove(runes.In(unicode.Cc)),
		runes.Remove(runes.In(unicode.Cf)),
		runes.Remove(runes.In(unicode.Co)),
		runes.Remove(runes.In(unicode.Cs)),
		runes.Remove(runes.In(unicode.Other)),
		runes.Remove(runes.In(unicode.Zl)),
		runes.Remove(runes.In(unicode.Zp)),
		norm.NFC)
	newName, _, err := transform.String(t, fileName)
	if err != nil {
		return path.Base(fileName)
	}
	if len(newName) == 0 {
		newName = "_"
	}
	return path.Base(newName)
}

func (s *Server) postHandler(w http.ResponseWriter, r *http.Request) {
	maxSize := s.effectiveMaxUploadSize(r)
	if maxSize > 0 {
		// Hard stop for clients that lie about (or omit) Content-Length.
		// The 1 MiB headroom covers multipart boundaries and form fields.
		r.Body = http.MaxBytesReader(w, r.Body, maxSize+(1<<20))
	}

	if err := r.ParseMultipartForm(_24K); nil != err {
		if isBodyTooLarge(err) {
			s.logger.Print("Entity too large")
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Error occurred copying to output stream", http.StatusInternalServerError)
		return
	}

	token := token(s.randomTokenLength)

	w.Header().Set("Content-Type", "text/plain")

	responseBody := ""

	for _, fHeaders := range r.MultipartForm.File {
		for _, fHeader := range fHeaders {
			filename := sanitize(fHeader.Filename)
			contentType := mime.TypeByExtension(filepath.Ext(fHeader.Filename))

			var f io.Reader
			var err error

			if f, err = fHeader.Open(); err != nil {
				s.logger.Printf("%s", err.Error())
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			file, err := os.CreateTemp(s.tempPath, "transfer-")
			defer s.cleanTmpFile(file)

			if err != nil {
				s.logger.Printf("%s", err.Error())
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			n, err := io.Copy(file, f)
			if err != nil {
				if isBodyTooLarge(err) {
					s.logger.Print("Entity too large")
					http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
					return
				}
				s.logger.Printf("%s", err.Error())
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			contentLength := n

			_, err = file.Seek(0, io.SeekStart)
			if err != nil {
				s.logger.Printf("%s", err.Error())
				return
			}

			if maxSize > 0 && contentLength > maxSize {
				s.logger.Print("Entity too large")
				http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
				return
			}

			metadata, err := s.metadataForRequest(contentType, contentLength, r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			buffer := &bytes.Buffer{}
			if err := json.NewEncoder(buffer).Encode(metadata); err != nil {
				s.logger.Printf("%s", err.Error())
				http.Error(w, "Could not encode metadata", http.StatusInternalServerError)

				return
			} else if err := s.storage.Put(r.Context(), token, fmt.Sprintf("%s.metadata", filename), buffer, "text/json", uint64(buffer.Len())); err != nil {
				s.logger.Printf("%s", err.Error())
				http.Error(w, "Could not save metadata", http.StatusInternalServerError)

				return
			}

			s.logger.Printf("Uploading %s %s %d %s", token, filename, contentLength, contentType)

			if err = s.storage.Put(r.Context(), token, filename, file, contentType, uint64(contentLength)); err != nil {
				s.logger.Printf("Backend storage error: %s", err.Error())
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return

			}

			filename = url.PathEscape(filename)
			relativeURL, _ := url.Parse(path.Join(s.proxyPath, token, filename))
			deleteURL, _ := url.Parse(path.Join(s.proxyPath, token, filename, metadata.DeletionToken))
			resolvedURL := resolveURL(r, relativeURL, s.proxyPort)
			resolvedDelete := resolveURL(r, deleteURL, s.proxyPort)
			w.Header().Add("X-Url-Delete", resolvedDelete)
			responseBody += fmt.Sprintln(resolvedURL)
			user := currentUserFromRequest(r)
			s.fireUploadWebhook(uploadEvent{
				Filename:    filename,
				ContentType: contentType,
				Size:        contentLength,
				URL:         resolvedURL,
				DeleteURL:   resolvedDelete,
				User:        user,
			})
		}
	}
	_, err := w.Write([]byte(responseBody))
	if err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) cleanTmpFile(f *os.File) {
	if f != nil {
		err := f.Close()
		if err != nil {
			s.logger.Printf("Error closing tmpfile: %s (%s)", err, f.Name())
		}

		err = os.Remove(f.Name())
		if err != nil {
			s.logger.Printf("Error removing tmpfile: %s (%s)", err, f.Name())
		}
	}
}

type metadata struct {
	// ContentType is the original uploading content type
	ContentType string
	// ContentLength is is the original uploading content length
	ContentLength int64
	// Downloads is the actual number of downloads
	Downloads int
	// MaxDownloads contains the maximum numbers of downloads
	MaxDownloads int
	// MaxDate contains the max age of the file
	MaxDate time.Time
	// DeletionToken contains the token to match against for deletion
	DeletionToken string
	// LastDownloadedAt is the timestamp of the most recent successful
	// download. Zero value means the file has never been downloaded.
	LastDownloadedAt time.Time
	// Uploader is the authenticated username that created the upload.
	// Empty means anonymous.
	Uploader string
	// PasswordHash is the bcrypt hash of the optional download password.
	// Empty means the link alone grants access.
	PasswordHash string
	UploadedAt   time.Time
}

func (s *Server) metadataForRequest(contentType string, contentLength int64, r *http.Request) (metadata, error) {
	metadata := metadata{
		ContentType:   strings.ToLower(contentType),
		ContentLength: contentLength,
		MaxDate:       time.Time{},
		Downloads:     0,
		MaxDownloads:  -1,
		DeletionToken: token(s.randomTokenLength) + token(s.randomTokenLength),
		Uploader:      currentUserFromRequest(r),
		UploadedAt:    time.Now(),
	}

	if v := r.Header.Get("Max-Downloads"); v == "" {
	} else if v, err := strconv.Atoi(v); err != nil {
	} else {
		metadata.MaxDownloads = v
	}

	maxDays, _ := strconv.Atoi(r.Header.Get("Max-Days"))
	metadata.MaxDate = expiryAfter(metadata.UploadedAt, maxDays, s.uploadTTLFor(metadata.Uploader))

	if pw := r.Header.Get(passwordHeader); pw != "" {
		if len(pw) > maxUploadPassLen {
			return metadata, errors.New("password too long")
		}
		h, err := hashUploadPassword(pw)
		if err != nil {
			return metadata, err
		}
		metadata.PasswordHash = h
	}

	return metadata, nil
}

func (s *Server) uploadTTLFor(uploader string) time.Duration {
	if uploader == "" {
		return s.anonUploadTTL
	}
	return s.authUploadTTL
}

func expiryAfter(uploadedAt time.Time, days int, maxTTL time.Duration) time.Time {
	ttl := maxTTL
	if days > 0 && (maxTTL <= 0 || time.Duration(days) <= maxTTL/(24*time.Hour)) {
		ttl = time.Duration(days) * 24 * time.Hour
	}
	if ttl <= 0 {
		return time.Time{}
	}
	return uploadedAt.Add(ttl)
}

// effectiveMaxUploadSize picks the size cap for this request's tier:
// anonymous uploads get the anonymous cap, authenticated ones the
// server-wide max-upload-size. 0 means unlimited.
func (s *Server) effectiveMaxUploadSize(r *http.Request) int64 {
	if s.anonUploads && currentUserFromRequest(r) == "" {
		return s.anonMaxUploadSize
	}
	return s.maxUploadSize
}

// isBodyTooLarge detects the error http.MaxBytesReader returns when a
// request body blows past the wrapped limit.
func isBodyTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe) || strings.Contains(err.Error(), "request body too large")
}

func (s *Server) putHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)

	contentLength := r.ContentLength

	maxSize := s.effectiveMaxUploadSize(r)
	if maxSize > 0 && contentLength > maxSize {
		s.logger.Print("Entity too large")
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
		return
	}
	if maxSize > 0 {
		// Hard stop for bodies that exceed the declared Content-Length.
		r.Body = http.MaxBytesReader(w, r.Body, maxSize)
	}

	defer storage.CloseCheck(r.Body)

	reader := r.Body

	if contentLength < 1 {
		file, err := os.CreateTemp(s.tempPath, "transfer-")
		defer s.cleanTmpFile(file)
		if err != nil {
			s.logger.Printf("%s", err.Error())
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		// queue file to disk, because s3 needs content length
		n, err := io.Copy(file, r.Body)
		if err != nil {
			if isBodyTooLarge(err) {
				s.logger.Print("Entity too large")
				http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
				return
			}
			s.logger.Printf("%s", err.Error())
			http.Error(w, err.Error(), http.StatusInternalServerError)

			return
		}

		_, err = file.Seek(0, io.SeekStart)
		if err != nil {
			s.logger.Printf("%s", err.Error())
			http.Error(w, "Cannot reset cache file", http.StatusInternalServerError)

			return
		}

		contentLength = n

		reader = file
	}

	if maxSize > 0 && contentLength > maxSize {
		s.logger.Print("Entity too large")
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
		return
	}

	s.storeUpload(w, r, vars["filename"], reader, contentLength)
}

func (s *Server) storeUpload(w http.ResponseWriter, r *http.Request, rawName string, reader io.Reader, contentLength int64) {
	filename := sanitize(rawName)

	if contentLength == 0 {
		s.logger.Print("Empty content-length")
		http.Error(w, "Could not upload empty file", http.StatusBadRequest)
		return
	}

	contentType := mime.TypeByExtension(filepath.Ext(rawName))

	token := token(s.randomTokenLength)

	metadata, err := s.metadataForRequest(contentType, contentLength, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	buffer := &bytes.Buffer{}
	if err := json.NewEncoder(buffer).Encode(metadata); err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Could not encode metadata", http.StatusInternalServerError)
		return
	} else if !metadata.MaxDate.IsZero() && time.Now().After(metadata.MaxDate) {
		s.logger.Print("Invalid MaxDate")
		http.Error(w, "Invalid MaxDate, make sure Max-Days is smaller than 290 years", http.StatusBadRequest)
		return
	} else if err := s.storage.Put(r.Context(), token, fmt.Sprintf("%s.metadata", filename), buffer, "text/json", uint64(buffer.Len())); err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Could not save metadata", http.StatusInternalServerError)
		return
	}

	s.logger.Printf("Uploading %s %s %d %s", token, filename, contentLength, contentType)

	if err := s.storage.Put(r.Context(), token, filename, reader, contentType, uint64(contentLength)); err != nil {
		s.logger.Printf("Error putting new file: %s", err.Error())
		if err := s.storage.Delete(context.WithoutCancel(r.Context()), token, filename); err != nil {
			s.logger.Printf("Error removing partial upload %s/%s: %s", token, filename, err.Error())
		}
		http.Error(w, "Could not save file", http.StatusInternalServerError)
		return
	}

	// w.Statuscode = 200

	w.Header().Set("Content-Type", "text/plain")

	filename = url.PathEscape(filename)
	relativeURL, _ := url.Parse(path.Join(s.proxyPath, token, filename))
	deleteURL, _ := url.Parse(path.Join(s.proxyPath, token, filename, metadata.DeletionToken))

	resolvedURL := resolveURL(r, relativeURL, s.proxyPort)
	resolvedDelete := resolveURL(r, deleteURL, s.proxyPort)

	w.Header().Set("X-Url-Delete", resolvedDelete)

	_, _ = w.Write([]byte(resolvedURL))

	user := currentUserFromRequest(r)
	s.fireUploadWebhook(uploadEvent{
		Filename:    filename,
		ContentType: contentType,
		Size:        contentLength,
		URL:         resolvedURL,
		DeleteURL:   resolvedDelete,
		User:        user,
	})
}

func resolveURL(r *http.Request, u *url.URL, proxyPort string) string {
	r.URL.Path = ""

	return getURL(r, proxyPort).ResolveReference(u).String()
}

func archiveEntry(key, proxyPath string) (token, filename string, ok bool) {
	token, filename, found := strings.Cut(resolveKey(key, proxyPath), "/")
	if !found || token == "" || strings.Trim(token, SYMBOLS) != "" {
		return "", "", false
	}
	filename = sanitize(filename)
	return token, filename, filename != "." && filename != ".." && filename != "/"
}

func resolveKey(key, proxyPath string) string {
	key = strings.TrimPrefix(key, "/")

	key = strings.TrimPrefix(key, proxyPath)

	key = strings.ReplaceAll(key, "\\", "/")

	return key
}

func resolveWebAddress(r *http.Request, proxyPath string, proxyPort string) string {
	rUrl := getURL(r, proxyPort)

	var webAddress string

	if len(proxyPath) == 0 {
		webAddress = fmt.Sprintf("%s://%s/",
			rUrl.ResolveReference(rUrl).Scheme,
			rUrl.ResolveReference(rUrl).Host)
	} else {
		webAddress = fmt.Sprintf("%s://%s/%s",
			rUrl.ResolveReference(rUrl).Scheme,
			rUrl.ResolveReference(rUrl).Host,
			strings.TrimPrefix(proxyPath, "/"))
	}

	return webAddress
}

// Similar to the logic found here:
// https://github.com/golang/go/blob/release-branch.go1.14/src/net/http/clone.go#L22-L33
func cloneURL(u *url.URL) *url.URL {
	c := &url.URL{}
	*c = *u

	if u.User != nil {
		c.User = &url.Userinfo{}
		*c.User = *u.User
	}

	return c
}

func getURL(r *http.Request, proxyPort string) *url.URL {
	u := cloneURL(r.URL)

	if r.TLS != nil {
		u.Scheme = "https"
	} else if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		u.Scheme = proto
	} else {
		u.Scheme = "http"
	}

	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
		port = ""
	}

	p := idna.New(idna.ValidateForRegistration())
	var hostFromPunycode string
	hostFromPunycode, err = p.ToUnicode(host)
	if err == nil {
		host = hostFromPunycode
	}

	if len(proxyPort) != 0 {
		port = proxyPort
	}

	if len(port) == 0 {
		u.Host = host
	} else {
		if port == "80" && u.Scheme == "http" {
			u.Host = host
		} else if port == "443" && u.Scheme == "https" {
			u.Host = host
		} else {
			u.Host = net.JoinHostPort(host, port)
		}
	}

	return u
}

func (metadata metadata) remainingLimitHeaderValues() (remainingDownloads, remainingDays string) {
	if metadata.MaxDate.IsZero() {
		remainingDays = "n/a"
	} else {
		timeDifference := time.Until(metadata.MaxDate)
		remainingDays = strconv.Itoa(int(timeDifference.Hours()/24) + 1)
	}

	if metadata.MaxDownloads == -1 {
		remainingDownloads = "n/a"
	} else {
		remainingDownloads = strconv.Itoa(metadata.MaxDownloads - metadata.Downloads)
	}

	return remainingDownloads, remainingDays
}

func (s *Server) lock(token, filename string) {
	s.fileLock(token, filename).Lock()
}

func (s *Server) unlock(token, filename string) {
	s.fileLock(token, filename).Unlock()
}

func (s *Server) fileLock(token, filename string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(path.Join(token, filename)))
	return &s.locks[h.Sum32()%uint32(len(s.locks))]
}

func (s *Server) checkMetadata(ctx context.Context, token, filename string, increaseDownload bool) (metadata, error) {
	s.lock(token, filename)
	defer s.unlock(token, filename)

	var metadata metadata

	r, _, err := s.storage.Get(ctx, token, fmt.Sprintf("%s.metadata", filename), nil)
	defer storage.CloseCheck(r)

	if err != nil {
		return metadata, err
	}

	if err := json.NewDecoder(r).Decode(&metadata); err != nil {
		return metadata, err
	}
	if metadata.MaxDownloads != -1 && metadata.Downloads >= metadata.MaxDownloads {
		return metadata, errors.New("maxDownloads expired")
	}
	if !metadata.MaxDate.IsZero() && time.Now().After(metadata.MaxDate) {
		return metadata, errors.New("maxDate expired")
	}

	if increaseDownload {
		metadata.Downloads++
		metadata.LastDownloadedAt = time.Now()

		buffer := &bytes.Buffer{}
		if err := json.NewEncoder(buffer).Encode(metadata); err != nil {
			return metadata, errors.New("could not encode metadata")
		} else if err := s.storage.Put(ctx, token, fmt.Sprintf("%s.metadata", filename), buffer, "text/json", uint64(buffer.Len())); err != nil {
			return metadata, errors.New("could not save metadata")
		}
	}

	return metadata, nil
}

func (s *Server) checkDeletionToken(ctx context.Context, deletionToken, token, filename string) error {
	s.lock(token, filename)
	defer s.unlock(token, filename)

	var metadata metadata

	r, _, err := s.storage.Get(ctx, token, fmt.Sprintf("%s.metadata", filename), nil)
	defer storage.CloseCheck(r)

	if s.storage.IsNotExist(err) {
		return errors.New("metadata doesn't exist")
	} else if err != nil {
		return err
	}

	if err := json.NewDecoder(r).Decode(&metadata); err != nil {
		return err
	} else if metadata.DeletionToken != deletionToken {
		return errors.New("deletion token doesn't match")
	}

	return nil
}

func (s *Server) purgeHandler() {
	s.purgeOnce()
	ticker := time.NewTicker(s.purgeInterval)
	for range ticker.C {
		s.purgeOnce()
	}
}

func (s *Server) purgeOnce() {
	if err := s.storage.Purge(context.TODO(), s.purgeDays); err != nil {
		s.logger.Printf("error cleaning up expired files: %v", err)
	}
	if s.secrets != nil {
		if err := s.secrets.PurgeExpired(); err != nil {
			s.logger.Printf("error cleaning up expired secrets: %v", err)
		}
	}
}

func (s *Server) deleteHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)

	token := vars["token"]
	filename := vars["filename"]
	deletionToken := vars["deletionToken"]

	if err := s.checkDeletionToken(r.Context(), deletionToken, token, filename); err != nil {
		s.logger.Printf("Error metadata: %s", err.Error())
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	// Snapshot metadata + size before the file is gone so we can record the
	// deletion in the audit log.
	var (
		preDownloads int
		preSize      int64
	)
	if rc, _, err := s.storage.Get(r.Context(), token, fmt.Sprintf("%s.metadata", filename), nil); err == nil {
		var meta metadata
		if err := json.NewDecoder(rc).Decode(&meta); err == nil {
			preDownloads = meta.Downloads
			preSize = meta.ContentLength
		}
		_ = rc.Close()
	}

	err := s.storage.Delete(r.Context(), token, filename)
	if s.storage.IsNotExist(err) {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	} else if err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Could not delete file.", http.StatusInternalServerError)
		return
	}

	user := currentUserFromRequest(r)
	if s.deletions != nil {
		if err := s.deletions.Append(DeletionRecord{
			Token:     token,
			Filename:  filename,
			Size:      preSize,
			Downloads: preDownloads,
			User:      user,
		}); err != nil {
			s.logger.Printf("deletion log: %v", err)
		}
	}
	s.fireDeleteWebhook(uploadEvent{
		Filename:  filename,
		Size:      preSize,
		Downloads: preDownloads,
		User:      user,
	})
}

func (s *Server) uploadOptionsHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	token := vars["token"]
	filename := vars["filename"]

	var req struct {
		MaxDownloads int     `json:"maxDownloads"`
		Password     *string `json:"password"`
		MaxDays      *int    `json:"maxDays"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "The request could not be read, reload the page and try again", http.StatusBadRequest)
		return
	}
	if req.Password != nil && len(*req.Password) > maxUploadPassLen {
		http.Error(w, fmt.Sprintf("The password is too long, use at most %d characters", maxUploadPassLen), http.StatusBadRequest)
		return
	}

	passwordHash := ""
	if req.Password != nil && *req.Password != "" {
		h, err := hashUploadPassword(*req.Password)
		if err != nil {
			http.Error(w, "Could not save options", http.StatusInternalServerError)
			return
		}
		passwordHash = h
	}

	s.lock(token, filename)
	defer s.unlock(token, filename)

	rc, _, err := s.storage.Get(r.Context(), token, fmt.Sprintf("%s.metadata", filename), nil)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	var meta metadata
	err = json.NewDecoder(rc).Decode(&meta)
	storage.CloseCheck(rc)
	if err != nil || subtle.ConstantTimeCompare([]byte(meta.DeletionToken), []byte(vars["deletionToken"])) != 1 {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	meta.MaxDownloads = -1
	if req.MaxDownloads > 0 {
		meta.MaxDownloads = req.MaxDownloads
	}
	if req.Password != nil {
		meta.PasswordHash = passwordHash
	}
	if req.MaxDays != nil {
		if meta.UploadedAt.IsZero() {
			meta.UploadedAt = time.Now()
		}
		maxDate := expiryAfter(meta.UploadedAt, *req.MaxDays, s.uploadTTLFor(meta.Uploader))
		if !maxDate.IsZero() && time.Now().After(maxDate) {
			http.Error(w, "Auto-delete date would already be in the past", http.StatusBadRequest)
			return
		}
		meta.MaxDate = maxDate
	}

	buffer := &bytes.Buffer{}
	if err := json.NewEncoder(buffer).Encode(meta); err != nil {
		http.Error(w, "Could not save options", http.StatusInternalServerError)
		return
	}
	if err := s.storage.Put(r.Context(), token, fmt.Sprintf("%s.metadata", filename), buffer, "text/json", uint64(buffer.Len())); err != nil {
		s.logger.Printf("upload options: %v", err)
		http.Error(w, "Could not save options", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) zipHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)

	files := vars["files"]

	zipfilename := fmt.Sprintf("transfersh-%d.zip", uint16(time.Now().UnixNano()))

	w.Header().Set("Content-Type", "application/zip")
	commonHeader(w, zipfilename)

	zw := zip.NewWriter(w)

	for _, key := range strings.Split(files, ",") {
		token, filename, ok := archiveEntry(key, s.proxyPath)
		if !ok {
			continue
		}

		if m, err := s.checkMetadata(r.Context(), token, filename, false); err != nil {
			s.logger.Printf("Error metadata: %s", err.Error())
			continue
		} else if ok, _ := s.passwordSatisfied(r, m, token, filename); !ok {
			s.logger.Printf("skipping password protected %s/%s", token, filename)
			continue
		} else if _, err := s.checkMetadata(r.Context(), token, filename, true); err != nil {
			continue
		}

		reader, _, err := s.storage.Get(r.Context(), token, filename, nil)
		defer storage.CloseCheck(reader)

		if err != nil {
			if s.storage.IsNotExist(err) {
				http.Error(w, "File not found", 404)
				return
			}

			s.logger.Printf("%s", err.Error())
			http.Error(w, "Could not retrieve file.", http.StatusInternalServerError)
			return
		}

		header := &zip.FileHeader{
			Name:   filename,
			Method: zip.Store,

			Modified: time.Now().UTC(),
		}

		fw, err := zw.CreateHeader(header)

		if err != nil {
			s.logger.Printf("%s", err.Error())
			http.Error(w, "Internal server error.", http.StatusInternalServerError)
			return
		}

		if _, err = io.Copy(fw, reader); err != nil {
			s.logger.Printf("%s", err.Error())
			http.Error(w, "Internal server error.", http.StatusInternalServerError)
			return
		}
	}

	if err := zw.Close(); err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Internal server error.", http.StatusInternalServerError)
		return
	}
}

func (s *Server) tarGzHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)

	files := vars["files"]

	tarfilename := fmt.Sprintf("transfersh-%d.tar.gz", uint16(time.Now().UnixNano()))

	w.Header().Set("Content-Type", "application/x-gzip")
	commonHeader(w, tarfilename)

	gw := gzip.NewWriter(w)
	defer storage.CloseCheck(gw)

	zw := tar.NewWriter(gw)
	defer storage.CloseCheck(zw)

	for _, key := range strings.Split(files, ",") {
		token, filename, ok := archiveEntry(key, s.proxyPath)
		if !ok {
			continue
		}

		if m, err := s.checkMetadata(r.Context(), token, filename, false); err != nil {
			s.logger.Printf("Error metadata: %s", err.Error())
			continue
		} else if ok, _ := s.passwordSatisfied(r, m, token, filename); !ok {
			s.logger.Printf("skipping password protected %s/%s", token, filename)
			continue
		} else if _, err := s.checkMetadata(r.Context(), token, filename, true); err != nil {
			continue
		}

		reader, contentLength, err := s.storage.Get(r.Context(), token, filename, nil)
		defer storage.CloseCheck(reader)

		if err != nil {
			if s.storage.IsNotExist(err) {
				http.Error(w, "File not found", 404)
				return
			}

			s.logger.Printf("%s", err.Error())
			http.Error(w, "Could not retrieve file.", http.StatusInternalServerError)
			return
		}

		header := &tar.Header{
			Name: filename,
			Size: int64(contentLength),
		}

		err = zw.WriteHeader(header)
		if err != nil {
			s.logger.Printf("%s", err.Error())
			http.Error(w, "Internal server error.", http.StatusInternalServerError)
			return
		}

		if _, err = io.Copy(zw, reader); err != nil {
			s.logger.Printf("%s", err.Error())
			http.Error(w, "Internal server error.", http.StatusInternalServerError)
			return
		}
	}
}

func (s *Server) tarHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)

	files := vars["files"]

	tarfilename := fmt.Sprintf("transfersh-%d.tar", uint16(time.Now().UnixNano()))

	w.Header().Set("Content-Type", "application/x-tar")
	commonHeader(w, tarfilename)

	zw := tar.NewWriter(w)
	defer storage.CloseCheck(zw)

	for _, key := range strings.Split(files, ",") {
		token, filename, ok := archiveEntry(key, s.proxyPath)
		if !ok {
			continue
		}

		if m, err := s.checkMetadata(r.Context(), token, filename, false); err != nil {
			s.logger.Printf("Error metadata: %s", err.Error())
			continue
		} else if ok, _ := s.passwordSatisfied(r, m, token, filename); !ok {
			s.logger.Printf("skipping password protected %s/%s", token, filename)
			continue
		} else if _, err := s.checkMetadata(r.Context(), token, filename, true); err != nil {
			continue
		}

		reader, contentLength, err := s.storage.Get(r.Context(), token, filename, nil)
		defer storage.CloseCheck(reader)

		if err != nil {
			if s.storage.IsNotExist(err) {
				http.Error(w, "File not found", 404)
				return
			}

			s.logger.Printf("%s", err.Error())
			http.Error(w, "Could not retrieve file.", http.StatusInternalServerError)
			return
		}

		header := &tar.Header{
			Name: filename,
			Size: int64(contentLength),
		}

		err = zw.WriteHeader(header)
		if err != nil {
			s.logger.Printf("%s", err.Error())
			http.Error(w, "Internal server error.", http.StatusInternalServerError)
			return
		}

		if _, err = io.Copy(zw, reader); err != nil {
			s.logger.Printf("%s", err.Error())
			http.Error(w, "Internal server error.", http.StatusInternalServerError)
			return
		}
	}
}

func (s *Server) headHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)

	token := vars["token"]
	filename := vars["filename"]

	metadata, err := s.checkMetadata(r.Context(), token, filename, false)

	if err != nil {
		s.logger.Printf("Error metadata: %s", err.Error())
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	if ok, throttled := s.passwordSatisfied(r, metadata, token, filename); !ok {
		if throttled {
			http.Error(w, tooManyAttempts, http.StatusTooManyRequests)
			return
		}
		http.Error(w, "Password required", http.StatusUnauthorized)
		return
	}

	contentType := metadata.ContentType
	contentLength, err := s.storage.Head(r.Context(), token, filename)
	if s.storage.IsNotExist(err) {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	} else if err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Could not retrieve file.", http.StatusInternalServerError)
		return
	}

	remainingDownloads, remainingDays := metadata.remainingLimitHeaderValues()

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.FormatUint(contentLength, 10))
	w.Header().Set("Connection", "close")
	w.Header().Set("X-Remaining-Downloads", remainingDownloads)
	w.Header().Set("X-Remaining-Days", remainingDays)
	w.Header().Set("Vary", "Range, Referer")

	if s.storage.IsRangeSupported() {
		w.Header().Set("Accept-Ranges", "bytes")
	}
}

func (s *Server) getHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)

	action := vars["action"]
	token := vars["token"]
	filename := vars["filename"]

	metadata, err := s.checkMetadata(r.Context(), token, filename, false)

	if err != nil {
		s.logger.Printf("Error metadata: %s", err.Error())
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	if ok, throttled := s.passwordSatisfied(r, metadata, token, filename); !ok {
		if throttled {
			http.Error(w, tooManyAttempts, http.StatusTooManyRequests)
			return
		}
		http.Error(w, "Password required", http.StatusUnauthorized)
		return
	}
	if metadata, err = s.checkMetadata(r.Context(), token, filename, true); err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	var rng *storage.Range
	if r.Header.Get("Range") != "" {
		rng = storage.ParseRange(r.Header.Get("Range"))
	}

	contentType := metadata.ContentType
	reader, contentLength, err := s.storage.Get(r.Context(), token, filename, rng)
	defer storage.CloseCheck(reader)

	if s.storage.IsNotExist(err) {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	} else if err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Could not retrieve file.", http.StatusInternalServerError)
		return
	}
	if rng != nil {
		cr := rng.ContentRange()
		if cr != "" {
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("Content-Range", cr)
			if rng.Limit > 0 {
				reader = io.NopCloser(io.LimitReader(reader, int64(rng.Limit)))
			}
		}
	}

	var disposition string
	if action == "inline" {
		disposition = "inline"
		/*
			metadata.ContentType is unable to determine the type of the content,
			So add text/plain in this case to fix XSS related issues/
		*/
		if strings.TrimSpace(contentType) == "" {
			contentType = "text/plain; charset=utf-8"
		}
	} else {
		disposition = "attachment"
	}

	remainingDownloads, remainingDays := metadata.remainingLimitHeaderValues()

	w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"`, disposition, filename))
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Remaining-Downloads", remainingDownloads)
	w.Header().Set("X-Remaining-Days", remainingDays)

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.FormatUint(contentLength, 10))
	w.Header().Set("Vary", "Range, Referer")

	if rng != nil && rng.ContentRange() != "" {
		w.WriteHeader(http.StatusPartialContent)
	}

	if disposition == "inline" && canContainsXSS(contentType) {
		reader = io.NopCloser(bluemonday.UGCPolicy().SanitizeReader(reader))
	}

	if _, err = io.Copy(w, reader); err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Error occurred copying to output stream", http.StatusInternalServerError)
		return
	}

	relativeURL, _ := url.Parse(path.Join(s.proxyPath, token, filename))
	resolved := resolveURL(r, relativeURL, s.proxyPort)
	s.fireDownloadWebhook(uploadEvent{
		Filename:    filename,
		ContentType: metadata.ContentType,
		Size:        int64(contentLength),
		URL:         resolved,
		Downloads:   metadata.Downloads,
	})
}

func commonHeader(w http.ResponseWriter, filename string) {
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
	w.Header().Set("Connection", "close")
	w.Header().Set("Cache-Control", "no-store")
}

// RedirectHandler is a no-op pass-through. TLS termination is handled by the reverse proxy.
func (s *Server) RedirectHandler(h http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r)
	}
}

// securityHeaders adds defense-in-depth response headers to every request.
// The reverse proxy may already set similar headers; setting them here too
// keeps things sane when the app is hit directly.
func securityHeaders(h http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// SAMEORIGIN rather than DENY because the sandboxed preview pages
		// frame /get/ URLs from the same host.
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", contentSecurityPolicy())
		h.ServeHTTP(w, r)
	}
}

func contentSecurityPolicy() string {
	scripts, connect := "'self' "+themeBootstrapHash, "'self'"
	if cfg := activeUmami.Load(); cfg != nil {
		if u, err := url.Parse(cfg.scriptURL); err == nil && u.Host != "" {
			origin := u.Host
			if u.Scheme == "http" || u.Scheme == "https" {
				origin = u.Scheme + "://" + u.Host
			}
			scripts += " " + origin
			connect += " " + origin
		}
	}
	return "default-src 'self'; script-src " + scripts + "; style-src 'self'; img-src 'self' data:; " +
		"connect-src " + connect + "; frame-src 'self'; frame-ancestors 'self'; " +
		"base-uri 'self'; form-action 'self'"
}

// LoveHandler Create a log handler for every request it receives.
func LoveHandler(h http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-made-with", "<3 by DutchCoders")
		w.Header().Set("x-served-by", "Proudly served by DutchCoders")
		w.Header().Set("server", "transfer HTTP Server")
		h.ServeHTTP(w, r)
	}
}

func ipFilterHandler(h http.Handler, ipFilterOptions *IPFilterOptions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ipFilterOptions == nil {
			h.ServeHTTP(w, r)
		} else {
			WrapIPFilter(h, ipFilterOptions).ServeHTTP(w, r)
		}
	}
}

func (s *Server) basicAuthHandler(h http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.authUser == "" && s.authPass == "" && s.authHtpasswd == "" {
			h.ServeHTTP(w, r)
			return
		}

		if s.authHtpasswd != "" {
			s.htpasswdMu.RLock()
			loaded := s.htpasswdFile != nil
			s.htpasswdMu.RUnlock()
			if !loaded {
				if err := s.reloadHtpasswdFile(); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}
		}

		if s.authIPFilter == nil && s.authIPFilterOptions != nil {
			s.authIPFilter = newIPFilter(s.authIPFilterOptions)
		}

		w.Header().Set("WWW-Authenticate", "Basic realm=\"Restricted\"")

		var authorized bool
		if s.authIPFilter != nil {
			remoteIP := realIPFromRequest(r)
			authorized = s.authIPFilter.Allowed(remoteIP)
		}

		username, password, authOK := r.BasicAuth()
		if !authOK && !authorized {
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}
		var attempt *authAttempt
		if !authorized {
			keys := []string{ipKey(r)}
			if !looksLikeAPIToken(password) {
				keys = append(keys, userKey(username))
			}
			var allowed bool
			if attempt, allowed = s.authThrottle.begin(keys...); !allowed {
				http.Error(w, tooManyAttempts, http.StatusTooManyRequests)
				return
			}
		}

		// API-token path: when the presented credential is shaped like
		// a token, route it exclusively through the token store and
		// never fall back to password checks. Mixing the two would let
		// an attacker probe for token-shaped passwords against the
		// htpasswd file.
		if !authorized && looksLikeAPIToken(password) {
			if s.userMeta != nil && username != "" {
				if tok, err := s.userMeta.VerifyAPIToken(username, password); err == nil {
					authorized = true
					s.authBgTasks.Add(1)
					go func(name, id string) {
						defer s.authBgTasks.Done()
						if err := s.userMeta.TouchAPIToken(name, id); err != nil {
							s.logger.Printf("auth: touch api token %s/%s: %v", name, id, err)
						}
					}(username, tok.ID)
				}
			}
			if !authorized {
				http.Error(w, "Not authorized", http.StatusUnauthorized)
				return
			}
		}

		passwordMatched := !authorized && s.authUser != "" && s.authPass != "" && username == s.authUser && password == s.authPass

		if !authorized && !passwordMatched {
			s.htpasswdMu.RLock()
			f := s.htpasswdFile
			s.htpasswdMu.RUnlock()
			if f != nil {
				passwordMatched = f.Match(username, password)
			}
		}

		if passwordMatched {
			if !s.passwordAuthAllowed(username) {
				attempt.succeeded()
				http.Error(w, "Two-factor authentication is required for this account, use an API token instead of the password", http.StatusUnauthorized)
				return
			}
			authorized = true
		}

		if !authorized {
			http.Error(w, "Not authorized", http.StatusUnauthorized)
			return
		}
		attempt.succeeded()

		if username != "" {
			r = r.WithContext(withAuthUser(r.Context(), username))
		}
		h.ServeHTTP(w, r)
	}
}

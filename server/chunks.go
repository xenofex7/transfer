package server

import (
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/mux"
)

const (
	chunkMaxSize   = 64 << 20
	chunkIdleLimit = time.Hour
	chunkIDLength  = 32
	uploadOffset   = "Upload-Offset"
)

type chunkUpload struct {
	mu       sync.Mutex
	file     *os.File
	size     int64
	owner    string
	lastSeen time.Time
}

type chunkStore struct {
	mu      sync.Mutex
	uploads map[string]*chunkUpload
}

func (cs *chunkStore) add(id string, u *chunkUpload) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.uploads == nil {
		cs.uploads = map[string]*chunkUpload{}
	}
	cs.uploads[id] = u
}

func (cs *chunkStore) get(id, owner string) *chunkUpload {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	u := cs.uploads[id]
	if u == nil || u.owner != owner {
		return nil
	}
	return u
}

func (cs *chunkStore) take(id, owner string) *chunkUpload {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	u := cs.uploads[id]
	if u == nil || u.owner != owner {
		return nil
	}
	delete(cs.uploads, id)
	return u
}

func (cs *chunkStore) takeStale(now time.Time) []*chunkUpload {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	var stale []*chunkUpload
	for id, u := range cs.uploads {
		if !u.mu.TryLock() {
			continue
		}
		if now.Sub(u.lastSeen) > chunkIdleLimit {
			delete(cs.uploads, id)
			stale = append(stale, u)
		}
		u.mu.Unlock()
	}
	return stale
}

func (s *Server) chunkStartHandler(w http.ResponseWriter, r *http.Request) {
	for _, u := range s.chunks.takeStale(time.Now()) {
		s.cleanTmpFile(u.file)
	}

	file, err := os.CreateTemp(s.tempPath, "transfer-chunks-")
	if err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Could not start upload", http.StatusInternalServerError)
		return
	}

	id := token(chunkIDLength)
	s.chunks.add(id, &chunkUpload{file: file, owner: currentUserFromRequest(r), lastSeen: time.Now()})

	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(id))
}

func (s *Server) chunkAppendHandler(w http.ResponseWriter, r *http.Request) {
	u := s.chunks.get(mux.Vars(r)["id"], currentUserFromRequest(r))
	if u == nil {
		http.Error(w, "Unknown upload", http.StatusNotFound)
		return
	}

	offset, err := strconv.ParseInt(r.Header.Get(uploadOffset), 10, 64)
	if err != nil {
		http.Error(w, "Missing or invalid "+uploadOffset, http.StatusBadRequest)
		return
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	u.lastSeen = time.Now()

	if offset != u.size {
		w.Header().Set(uploadOffset, strconv.FormatInt(u.size, 10))
		http.Error(w, "Offset mismatch", http.StatusConflict)
		return
	}

	limit := int64(chunkMaxSize)
	if maxSize := s.effectiveMaxUploadSize(r); maxSize > 0 {
		limit = min(limit, maxSize-u.size)
	}
	if r.ContentLength > limit {
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
		return
	}

	if _, err := u.file.Seek(u.size, io.SeekStart); err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Could not write chunk", http.StatusInternalServerError)
		return
	}
	n, err := io.Copy(u.file, http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		if truncErr := u.file.Truncate(u.size); truncErr != nil {
			s.logger.Printf("%s", truncErr.Error())
		}
		if isBodyTooLarge(err) {
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Could not write chunk", http.StatusBadRequest)
		return
	}
	u.size += n

	w.Header().Set(uploadOffset, strconv.FormatInt(u.size, 10))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) chunkFinishHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	u := s.chunks.take(vars["id"], currentUserFromRequest(r))
	if u == nil {
		http.Error(w, "Unknown upload", http.StatusNotFound)
		return
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	defer s.cleanTmpFile(u.file)

	if _, err := u.file.Seek(0, io.SeekStart); err != nil {
		s.logger.Printf("%s", err.Error())
		http.Error(w, "Could not read upload", http.StatusInternalServerError)
		return
	}

	s.storeUpload(w, r, vars["filename"], u.file, u.size)
}

func (s *Server) chunkAbortHandler(w http.ResponseWriter, r *http.Request) {
	u := s.chunks.take(mux.Vars(r)["id"], currentUserFromRequest(r))
	if u == nil {
		http.Error(w, "Unknown upload", http.StatusNotFound)
		return
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	s.cleanTmpFile(u.file)
	w.WriteHeader(http.StatusNoContent)
}

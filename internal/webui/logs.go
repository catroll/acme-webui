package webui

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"acme-webui/internal/acme"
	"acme-webui/internal/store"
)

type rotatedFile struct {
	Name    string
	Size    int64
	ModTime string
}

type logsView struct {
	basePage
	Path    string
	Exists  bool
	Size    int64
	Mod     string
	Lines   int
	Filter  string
	Content []string
	Error   string
	Rotated []rotatedFile
	Jobs    []store.Job
}

func (s *Server) logsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines <= 0 || lines > 5000 {
		lines = 300
	}
	filter := strings.TrimSpace(r.URL.Query().Get("filter"))

	view := logsView{basePage: s.base(r, "acme.sh log", "logs"), Path: s.cfg.ACME.LogFile, Lines: lines, Filter: filter}
	if info, err := os.Stat(view.Path); err == nil {
		view.Exists, view.Size, view.Mod = true, info.Size(), info.ModTime().Format("2006-01-02 15:04:05")
		content, _, err := acme.TailLog(view.Path, lines, filter)
		if err != nil {
			view.Error = err.Error()
		}
		view.Content = content
	} else {
		view.Error = err.Error()
	}

	// Rotated copies next to the live log.
	dir := filepath.Dir(view.Path)
	base := filepath.Base(view.Path)
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if name == base || !strings.HasPrefix(name, base+".") {
				continue
			}
			if info, err := e.Info(); err == nil {
				view.Rotated = append(view.Rotated, rotatedFile{Name: name, Size: info.Size(), ModTime: info.ModTime().Format("2006-01-02 15:04")})
			}
		}
		sort.Slice(view.Rotated, func(i, j int) bool { return view.Rotated[i].Name > view.Rotated[j].Name })
	}

	view.Jobs, _ = s.store.ListJobs(ctx, "", "", "", 10, 0)
	s.render(w, r, "logs", http.StatusOK, view)
}

func (s *Server) logsDownload(w http.ResponseWriter, r *http.Request) {
	path := s.cfg.ACME.LogFile
	if name := r.URL.Query().Get("file"); name != "" {
		// Only the live log and its rotation copies are downloadable; the
		// directory also holds account.conf and the credentials acme.sh keeps.
		base := filepath.Base(s.cfg.ACME.LogFile)
		if name != filepath.Base(name) || strings.Contains(name, "..") ||
			(name != base && !strings.HasPrefix(name, base+".")) {
			s.renderError(w, r, http.StatusBadRequest, "invalid file name")
			return
		}
		path = filepath.Join(filepath.Dir(s.cfg.ACME.LogFile), name)
	}
	f, err := os.Open(path)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, err.Error())
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(path)+`"`)
	http.ServeContent(w, r, filepath.Base(path), info.ModTime(), f)
}

func (s *Server) logsRotate(w http.ResponseWriter, r *http.Request) {
	if info, err := os.Stat(s.cfg.ACME.LogFile); err != nil || info.Size() == 0 {
		s.redirect(w, r, "/logs", "warn", "log file is empty or missing; nothing to rotate")
		return
	}
	rotated, err := acme.RotateLog(s.cfg.ACME.LogFile, 1)
	if err != nil {
		s.redirect(w, r, "/logs", "danger", "rotation failed: "+err.Error())
		return
	}
	if !rotated {
		s.redirect(w, r, "/logs", "warn", "log file not found")
		return
	}
	s.logger.Info("acme.sh log rotated manually", "path", s.cfg.ACME.LogFile, "actor", s.identity(r))
	s.redirect(w, r, "/logs", "success", "log rotated; previous content is in "+filepath.Base(s.cfg.ACME.LogFile)+".1")
}

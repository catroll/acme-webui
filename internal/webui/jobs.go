package webui

import (
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"time"

	"acme-webui/internal/jobs"
	"acme-webui/internal/store"
)

type jobsView struct {
	basePage
	Jobs     []store.Job
	Total    int
	Kind     string
	Status   string
	Domain   string
	PageNo   int
	Prev     int
	Next     int
	Pages    int
	Limit    int
	HostCron []schedulerEntry
}

type schedulerEntry struct {
	Line string
	Spec string
	Next string
	Err  string
}

func (s *Server) jobsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	kind := r.URL.Query().Get("kind")
	status := r.URL.Query().Get("status")
	domain := r.URL.Query().Get("domain")
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	const limit = 50

	view := jobsView{basePage: s.base(r, "Renewal jobs", "jobs"), Kind: kind, Status: status, Domain: domain, PageNo: page, Limit: limit}
	var err error
	view.Total, err = s.store.CountJobs(ctx, kind, status, domain)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	view.Jobs, err = s.store.ListJobs(ctx, kind, status, domain, limit, (page-1)*limit)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	if view.Total > 0 {
		view.Pages = (view.Total + limit - 1) / limit
	}
	view.Prev = page - 1
	if view.Prev < 0 {
		view.Prev = 0
	}
	view.Next = page + 1
	if view.Pages > 0 && view.Next > view.Pages {
		view.Next = 0
	}
	for _, e := range s.hostCronFn(time.Now(), time.Local) {
		entry := schedulerEntry{Line: e.Line, Spec: e.Spec, Err: e.Err}
		if !e.Next.IsZero() {
			entry.Next = formatAt(e.Next)
		}
		view.HostCron = append(view.HostCron, entry)
	}
	s.render(w, r, "jobs", http.StatusOK, view)
}

// jobsStart starts a renewal pass over every certificate.
func (s *Server) jobsStart(w http.ResponseWriter, r *http.Request) {
	force := r.FormValue("force") == "on"
	created, err := s.runner.SubmitRenewAll(r.Context(), jobs.TriggerManual, s.identity(r), force)
	if err != nil {
		s.redirect(w, r, "/jobs", "danger", "cannot start renewal: "+err.Error())
		return
	}
	if len(created) == 0 {
		s.redirect(w, r, "/jobs", "warn", "acme.sh knows no certificates yet")
		return
	}
	msg := "queued renewal checks for " + strconv.Itoa(len(created)) + " certificate(s)"
	if force {
		msg += "; force is on, every certificate will be re-issued"
	}
	s.redirect(w, r, "/jobs", "info", msg)
}

type jobDetailView struct {
	basePage
	Job     store.Job
	Log     string
	Polling bool
}

func (s *Server) jobDetail(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	job, err := s.store.GetJob(r.Context(), id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "job not found")
		return
	}
	view := jobDetailView{basePage: s.base(r, "Job #"+strconv.FormatInt(job.ID, 10), "jobs"), Job: job}
	view.Polling = !job.Finished()
	if !view.Polling {
		path, err := s.jobLogFile(job)
		if err == nil {
			view.Log = jobLogExcerpt(path, 400)
		} else if job.Status != store.StatusQueued {
			view.Log = "(no log: " + err.Error() + ")"
		}
	}
	s.render(w, r, "job_detail", http.StatusOK, view)
}

func (s *Server) jobStatus(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	job, err := s.store.GetJob(r.Context(), id)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": job.ID, "status": job.Status, "finished": job.Finished(),
		"summary": job.Summary, "exit_code": job.ExitCode,
	})
}

func (s *Server) jobLog(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	job, err := s.store.GetJob(r.Context(), id)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	path, err := s.jobLogFile(job)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, "log not available", http.StatusNotFound)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="job-`+strconv.FormatInt(job.ID, 10)+`.log"`)
	http.ServeContent(w, r, "job.log", info.ModTime(), f)
}

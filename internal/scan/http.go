package scan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

// Register mounts the scan API. Only scan-specific routes are registered
// (the rest of /api/v1 belongs to the api module).
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/artifacts/{id}/scan", s.handleScanArtifact)
	mux.HandleFunc("GET /api/v1/artifacts/{id}/vulnerabilities", s.handleVulnerabilities)
	mux.HandleFunc("POST /api/v1/projects/{name}/scan", s.handleScanProject)
	mux.HandleFunc("GET /api/v1/scanners", s.handleScanners)
}

// loadArtifact resolves {id} and checks action on its project. It writes the
// response and returns nil on failure. Callers without read access get the
// same answer for missing and hidden artifacts.
func (s *Service) loadArtifact(w http.ResponseWriter, r *http.Request, action auth.Action) (*store.Artifact, *store.Project) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		app.WriteError(w, http.StatusBadRequest, "invalid artifact id")
		return nil, nil
	}
	ctx := r.Context()
	pr := auth.FromContext(ctx)
	a, err := s.d.Store.GetArtifact(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		if !pr.Authenticated() {
			app.Deny(w, r)
		} else {
			app.WriteError(w, http.StatusNotFound, "artifact not found")
		}
		return nil, nil
	}
	if err != nil {
		app.WriteError(w, http.StatusInternalServerError, err.Error())
		return nil, nil
	}
	p, err := s.d.Store.GetProject(ctx, a.ProjectID)
	if err != nil {
		app.WriteError(w, http.StatusInternalServerError, err.Error())
		return nil, nil
	}
	if !s.d.Auth.Can(ctx, pr, p, action) {
		if pr.Authenticated() && !s.d.Auth.Can(ctx, pr, p, auth.ActionRead) {
			app.WriteError(w, http.StatusNotFound, "artifact not found")
			return nil, nil
		}
		app.Deny(w, r)
		return nil, nil
	}
	return a, p
}

func (s *Service) handleScanArtifact(w http.ResponseWriter, r *http.Request) {
	a, p := s.loadArtifact(w, r, auth.ActionScan)
	if a == nil {
		return
	}
	rep, err := s.Schedule(r.Context(), a.ID)
	if errors.Is(err, ErrDisabled) {
		app.WriteError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if errors.Is(err, ErrNotScannable) {
		app.WriteError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		app.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.d.Store.Audit(r.Context(), store.AuditEntry{Username: auth.FromContext(r.Context()).Name, ProjectID: &p.ID, Action: "scan",
		Resource: a.Format + ":" + p.Name + "/" + a.Name + "@" + a.Version, Detail: fmt.Sprintf("report %d", rep.ID)})
	app.WriteJSON(w, http.StatusAccepted, rep)
}

type vulnResponse struct {
	Report *store.ScanReport `json:"report"`
	// LastSuccess is set when the latest report is not successful but an
	// older successful one exists; Vulnerabilities then come from it.
	LastSuccess     *store.ScanReport      `json:"last_success,omitempty"`
	Vulnerabilities []*store.Vulnerability `json:"vulnerabilities"`
}

func (s *Service) handleVulnerabilities(w http.ResponseWriter, r *http.Request) {
	a, _ := s.loadArtifact(w, r, auth.ActionRead)
	if a == nil {
		return
	}
	ctx := r.Context()
	resp := vulnResponse{Vulnerabilities: []*store.Vulnerability{}}
	latest, err := s.d.Store.LatestScanReport(ctx, a.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		app.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp.Report = latest
	src := latest
	if latest != nil && latest.Status != store.ScanSuccess {
		src = nil
		if ok, err := s.d.Store.LatestScanReportWithStatus(ctx, a.ID, store.ScanSuccess); err == nil {
			resp.LastSuccess, src = ok, ok
		}
	}
	if src != nil {
		vulns, err := s.d.Store.ListVulnerabilities(ctx, src.ID)
		if err != nil {
			app.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		want := map[string]bool{}
		for _, sv := range strings.Split(r.URL.Query().Get("severity"), ",") {
			if sv = strings.TrimSpace(sv); sv != "" {
				want[NormalizeSeverity(sv)] = true
			}
		}
		minRank := -1
		if m := r.URL.Query().Get("min_severity"); m != "" {
			minRank = SeverityRank(m)
		}
		minScore, _ := strconv.ParseFloat(r.URL.Query().Get("min_score"), 64)
		for _, v := range vulns {
			if len(want) > 0 && !want[NormalizeSeverity(v.Severity)] {
				continue
			}
			if minScore > 0 && (v.Score == nil || *v.Score < minScore) {
				continue
			}
			if SeverityRank(v.Severity) < minRank {
				continue
			}
			resp.Vulnerabilities = append(resp.Vulnerabilities, v)
		}
		sort.SliceStable(resp.Vulnerabilities, func(i, j int) bool {
			a, b := resp.Vulnerabilities[i], resp.Vulnerabilities[j]
			if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
				return ra > rb
			}
			return scoreOf(a) > scoreOf(b)
		})
	}
	app.WriteJSON(w, http.StatusOK, resp)
}

func (s *Service) handleScanProject(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pr := auth.FromContext(ctx)
	p, err := s.d.Store.GetProjectByName(ctx, r.PathValue("name"))
	if errors.Is(err, store.ErrNotFound) {
		if !pr.Authenticated() {
			app.Deny(w, r)
		} else {
			app.WriteError(w, http.StatusNotFound, "project not found")
		}
		return
	}
	if err != nil {
		app.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !s.d.Auth.Can(ctx, pr, p, auth.ActionScan) {
		if pr.Authenticated() && !s.d.Auth.Can(ctx, pr, p, auth.ActionRead) {
			app.WriteError(w, http.StatusNotFound, "project not found")
			return
		}
		app.Deny(w, r)
		return
	}
	if !s.enabled() {
		app.WriteError(w, http.StatusServiceUnavailable, ErrDisabled.Error())
		return
	}
	arts, err := s.d.Store.ListArtifacts(ctx, store.ArtifactFilter{ProjectID: p.ID})
	if err != nil {
		app.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	n := 0
	for _, a := range arts {
		if store.IsDockerNonImage(a) {
			continue // attestations, signatures, SBOMs, OCI artifacts: never scanned
		}
		if _, err := s.Schedule(ctx, a.ID); err != nil {
			s.log.Error("schedule scan", "artifact", a.ID, "err", err)
			continue
		}
		n++
	}
	s.d.Store.Audit(ctx, store.AuditEntry{Username: pr.Name, ProjectID: &p.ID, Action: "scan",
		Resource: "project:" + p.Name, Detail: fmt.Sprintf("%d artifacts queued", n)})
	app.WriteJSON(w, http.StatusAccepted, map[string]int{"queued": n})
}

// ScannerInfo describes a configured scanner for GET /api/v1/scanners.
type ScannerInfo struct {
	Name      string    `json:"name"`
	Formats   []string  `json:"formats"`
	Available bool      `json:"available"`
	Error     string    `json:"error,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

func (s *Service) handleScanners(w http.ResponseWriter, r *http.Request) {
	if !auth.FromContext(r.Context()).Authenticated() {
		app.Deny(w, r)
		return
	}
	app.WriteJSON(w, http.StatusOK, map[string]any{
		"enabled":  s.enabled(),
		"workers":  s.workers(),
		"scanners": s.ScannerHealth(r.Context()),
	})
}

// ScannerHealth returns availability of each scanner (cached for a minute).
func (s *Service) ScannerHealth(ctx context.Context) []ScannerInfo {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if s.health != nil && time.Since(s.healthAt) < time.Minute {
		return s.health
	}
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var out []ScannerInfo
	for _, sc := range s.Scanners {
		info := ScannerInfo{Name: sc.Name(), Available: true, CheckedAt: time.Now().UTC()}
		for _, f := range []string{store.FormatDocker, store.FormatPyPI, store.FormatComposer, store.FormatGo, store.FormatNpm} {
			if sc.Supports(&store.Artifact{Format: f}) {
				info.Formats = append(info.Formats, f)
			}
		}
		if hc, ok := sc.(HealthChecker); ok {
			if err := hc.Health(hctx); err != nil {
				info.Available, info.Error = false, err.Error()
			}
		}
		out = append(out, info)
	}
	s.health, s.healthAt = out, time.Now()
	return out
}

// scoreOf returns the finding's score, -1 when unknown (sorts last).
func scoreOf(v *store.Vulnerability) float64 {
	if v.Score == nil {
		return -1
	}
	return *v.Score
}

package api

import (
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/store"
)

const maxGroupDescription = 1024

type groupView struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	Description  string    `json:"description"`
	ProjectCount int       `json:"project_count"`
	CreatedAt    time.Time `json:"created_at"`
}

func newGroupView(g *store.Group, n int) *groupView {
	return &groupView{ID: g.ID, Name: g.Name, Description: g.Description, ProjectCount: n, CreatedAt: g.CreatedAt}
}

// visibleProjects returns the projects the caller may see, plus the caller's
// membership roles (users only).
func (m *Module) visibleProjects(r *http.Request) ([]*store.Project, map[int64]store.Role, error) {
	p := principal(r)
	all, err := m.d.Store.ListProjects(r.Context())
	if err != nil {
		return nil, nil, err
	}
	roles := map[int64]store.Role{}
	if p.Kind == auth.KindUser {
		if roles, err = m.d.Store.ListUserProjectIDs(r.Context(), p.User.ID); err != nil {
			return nil, nil, err
		}
	}
	out := all[:0]
	for _, proj := range all {
		_, member := roles[proj.ID]
		if p.ReadsAll() || proj.Public || member || seesInternal(p, proj) || (p.Kind == auth.KindRobot && m.robotSees(r.Context(), p.Robot, proj)) {
			out = append(out, proj)
		}
	}
	return out, roles, nil
}

// visibleGroupCounts returns, per group ID, the number of projects in it that
// the caller can see.
func (m *Module) visibleGroupCounts(r *http.Request) (map[int64]int, error) {
	if p := principal(r); p.ReadsAll() || p.Has(auth.CapGroups) {
		return m.d.Store.GroupProjectCounts(r.Context())
	}
	projs, _, err := m.visibleProjects(r)
	if err != nil {
		return nil, err
	}
	counts := map[int64]int{}
	for _, p := range projs {
		if p.GroupID != nil {
			counts[*p.GroupID]++
		}
	}
	return counts, nil
}

// groupNames maps group ID to name (for project views).
func (m *Module) groupNames(r *http.Request) (map[int64]string, error) {
	gs, err := m.d.Store.ListGroups(r.Context())
	if err != nil {
		return nil, err
	}
	out := make(map[int64]string, len(gs))
	for _, g := range gs {
		out[g.ID] = g.Name
	}
	return out, nil
}

func (m *Module) listGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := m.d.Store.ListGroups(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	counts, err := m.visibleGroupCounts(r)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	admin := principal(r).Has(auth.CapGroups)
	out := []*groupView{}
	for _, g := range gs {
		n := counts[g.ID]
		if !admin && n == 0 {
			continue
		}
		out = append(out, newGroupView(g, n))
	}
	app.WriteJSON(w, http.StatusOK, out)
}

func (m *Module) getGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	g, err := m.d.Store.GetGroup(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "group")
		return
	}
	counts, err := m.visibleGroupCounts(r)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	n := counts[g.ID]
	if !principal(r).Has(auth.CapGroups) && n == 0 {
		notFound(w, "group")
		return
	}
	app.WriteJSON(w, http.StatusOK, newGroupView(g, n))
}

type groupBody struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

func (b *groupBody) apply(g *store.Group) error {
	if b.Name != nil {
		name, err := store.NormalizeGroupName(*b.Name)
		if err != nil {
			return err
		}
		g.Name = name
	}
	if b.Description != nil {
		if utf8.RuneCountInString(*b.Description) > maxGroupDescription {
			return fmt.Errorf("description must be at most %d characters", maxGroupDescription)
		}
		g.Description = *b.Description
	}
	return nil
}

func (m *Module) createGroup(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapGroups) {
		return
	}
	var body groupBody
	if !decode(w, r, &body) {
		return
	}
	if body.Name == nil {
		badRequest(w, store.ErrInvalidGroupName.Error())
		return
	}
	g := &store.Group{}
	if err := body.apply(g); err != nil {
		badRequest(w, err.Error())
		return
	}
	if err := m.d.Store.CreateGroup(r.Context(), g); err != nil {
		m.groupErr(w, r, err)
		return
	}
	m.audit(r, nil, "create_group", "group:"+g.Name, "")
	app.WriteJSON(w, http.StatusCreated, newGroupView(g, 0))
}

func (m *Module) groupErr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrInvalidGroupName) {
		badRequest(w, err.Error())
		return
	}
	m.storeErr(w, r, err, "group")
}

func (m *Module) updateGroup(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapGroups) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	g, err := m.d.Store.GetGroup(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "group")
		return
	}
	var body groupBody
	if !decode(w, r, &body) {
		return
	}
	oldName := g.Name
	if err := body.apply(g); err != nil {
		badRequest(w, err.Error())
		return
	}
	if err := m.d.Store.UpdateGroup(r.Context(), g); err != nil {
		m.groupErr(w, r, err)
		return
	}
	detail := ""
	if oldName != g.Name {
		detail = "renamed from " + oldName
	}
	m.audit(r, nil, "update_group", "group:"+g.Name, detail)
	counts, err := m.d.Store.GroupProjectCounts(r.Context())
	if err != nil {
		m.internal(w, r, err)
		return
	}
	app.WriteJSON(w, http.StatusOK, newGroupView(g, counts[g.ID]))
}

func (m *Module) deleteGroup(w http.ResponseWriter, r *http.Request) {
	if !requireCap(w, r, auth.CapGroups) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	g, err := m.d.Store.GetGroup(r.Context(), id)
	if err != nil {
		m.storeErr(w, r, err, "group")
		return
	}
	if err := m.d.Store.DeleteGroup(r.Context(), id); err != nil {
		m.storeErr(w, r, err, "group")
		return
	}
	m.audit(r, nil, "delete_group", "group:"+g.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

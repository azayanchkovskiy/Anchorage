package api

import (
	"errors"
	"net/http"

	"anchorage/internal/app"
	"anchorage/internal/store"
)

// Renaming existing robots to the current name template (admin).
//
//	POST /api/v1/admin/robots/rename   {"dry_run": true}
//
// A changed template (settings robot_name_prefix / robot_name_separator)
// applies to new robots only; this action gives every existing robot the
// name the current template builds from its project and own name. Secrets,
// permissions and expiry stay, but every CI variable / docker login with the
// old name must be updated. dry_run (the default when omitted) only returns
// the mapping. With conflicts (the new name is held by another robot that
// keeps its name, by a user, or by two renamed robots at once) nothing is
// renamed: 409 with the same mapping. Every rename is audited
// (rename_robot, resource = new name, detail = old name).

type robotRenameItem struct {
	ID       int64  `json:"id"`
	Project  string `json:"project,omitempty"`
	OldName  string `json:"old_name"`
	NewName  string `json:"new_name"`
	Conflict string `json:"conflict,omitempty"` // "robot" | "user" | "duplicate"
}

type robotRenameResult struct {
	DryRun    bool              `json:"dry_run"`
	Prefix    string            `json:"prefix"`
	Separator string            `json:"separator"`
	Robots    []robotRenameItem `json:"robots"`    // robots whose name changes
	Unchanged int               `json:"unchanged"` // robots that already match the template
	Conflicts int               `json:"conflicts"`
}

func (m *Module) renameRobots(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) || !robotManager(w, r) {
		return
	}
	var body struct {
		DryRun *bool `json:"dry_run"`
	}
	raw, ok := readBody(w, r, true)
	if !ok {
		return
	}
	if raw != nil {
		if err := strictUnmarshal(raw, &body); err != nil {
			badRequest(w, "invalid JSON: "+err.Error())
			return
		}
	}
	dry := body.DryRun == nil || *body.DryRun
	ctx := r.Context()
	tmpl := m.d.Store.RobotNameTemplate(ctx)
	res := robotRenameResult{DryRun: dry, Prefix: tmpl.Prefix, Separator: tmpl.Separator, Robots: []robotRenameItem{}}

	type cand struct {
		rb      *store.Robot
		project string
	}
	var all []cand
	sys, err := m.d.Store.ListRobots(ctx, nil)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	for _, rb := range sys {
		all = append(all, cand{rb, ""})
	}
	projects, err := m.d.Store.ListProjects(ctx)
	if err != nil {
		m.internal(w, r, err)
		return
	}
	for _, proj := range projects {
		id := proj.ID
		rbs, err := m.d.Store.ListRobots(ctx, &id)
		if err != nil {
			m.internal(w, r, err)
			return
		}
		for _, rb := range rbs {
			all = append(all, cand{rb, proj.Name})
		}
	}

	projectOf := map[int64]*int64{}
	for _, c := range all {
		projectOf[c.rb.ID] = c.rb.ProjectID
	}
	kept := map[string]bool{} // names that stay
	targets := map[string]int{}
	var renames []store.RobotRename
	for _, c := range all {
		short := c.rb.Short(c.project)
		name := tmpl.FullName(c.project, short)
		if name == c.rb.Name {
			kept[name] = true
			res.Unchanged++
			continue
		}
		targets[name]++
		res.Robots = append(res.Robots, robotRenameItem{ID: c.rb.ID, Project: c.project, OldName: c.rb.Name, NewName: name})
		renames = append(renames, store.RobotRename{ID: c.rb.ID, Name: name, ShortName: short})
	}
	for i := range res.Robots {
		it := &res.Robots[i]
		switch {
		case kept[it.NewName]:
			it.Conflict = "robot"
		case targets[it.NewName] > 1:
			it.Conflict = "duplicate"
		default:
			if u, err := m.d.Store.GetUserByName(ctx, it.NewName); err == nil && u != nil {
				it.Conflict = "user"
			} else if err != nil && !errors.Is(err, store.ErrNotFound) {
				m.internal(w, r, err)
				return
			}
		}
		if it.Conflict != "" {
			res.Conflicts++
		}
	}
	if dry {
		app.WriteJSON(w, http.StatusOK, res)
		return
	}
	if res.Conflicts > 0 {
		app.WriteJSON(w, http.StatusConflict, res)
		return
	}
	if err := m.d.Store.RenameRobots(ctx, renames); err != nil {
		if errors.Is(err, store.ErrConflict) {
			app.WriteJSON(w, http.StatusConflict, res)
			return
		}
		m.internal(w, r, err)
		return
	}
	m.d.Auth.InvalidateCache()
	for _, it := range res.Robots {
		m.audit(r, projectOf[it.ID], "rename_robot", it.NewName, "renamed from "+it.OldName)
	}
	app.WriteJSON(w, http.StatusOK, res)
}

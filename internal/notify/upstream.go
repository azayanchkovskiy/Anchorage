package notify

import (
	"context"
	"fmt"
	"strings"

	"anchorage/internal/store"
)

// UpstreamInfo is the content of an upstream_new_version notification:
// a watched image or package has a newer version (or the watched tag a new
// digest) upstream or, for hosted packages, in Anchorage itself.
type UpstreamInfo struct {
	WatchID  int64  `json:"watch_id"`
	Kind     string `json:"kind"`   // image | package
	Format   string `json:"format"` // docker | pypi | composer | npm | go
	Name     string `json:"name"`   // repository in the project / package name
	Upstream string `json:"upstream"`
	Policy   string `json:"policy"` // semver | digest
	Current  string `json:"current"`
	New      string `json:"new"`
	// CurrentDigest / NewDigest: digests of the watched tag (policy digest).
	CurrentDigest string `json:"current_digest,omitempty"`
	NewDigest     string `json:"new_digest,omitempty"`
	// UpstreamLink is the public page of the new version (Docker Hub, PyPI…).
	UpstreamLink string `json:"upstream_link,omitempty"`
	// Owner is the project's responsible person (username, display name).
	Owner     string `json:"owner,omitempty"`
	OwnerName string `json:"owner_name,omitempty"`
	OwnerMail string `json:"owner_email,omitempty"`
	// AutoImport: the new version is being imported automatically.
	AutoImport bool `json:"auto_import,omitempty"`
}

// NewVersion queues an upstream_new_version notification for the
// channels of the project (and the global ones it inherits).
func (s *Service) NewVersion(projectID int64, info *UpstreamInfo) {
	s.enqueue(job{event: EventUpstreamNewVersion, projectID: projectID, upstream: info})
}

func (u *UpstreamInfo) subject() string {
	if u.Kind == store.WatchImage {
		return "Образ"
	}
	fm := map[string]string{"pypi": "PyPI", "composer": "Composer", "go": "Go", "npm": "npm"}[u.Format]
	if fm == "" {
		fm = u.Format
	}
	return "Пакет " + fm
}

func (u *UpstreamInfo) change() (from, to string) {
	if u.Policy == store.PolicyDigest {
		return clip(u.Current, 80) + "@" + shortDigest(u.CurrentDigest), clip(u.Current, 80) + "@" + shortDigest(u.NewDigest)
	}
	return clip(u.Current, 80), clip(u.New, 80)
}

func (u *UpstreamInfo) headline() string {
	if u.Kind == store.WatchImage && u.Policy == store.PolicyDigest {
		return "Anchorage: образ обновлён в исходном реестре"
	}
	return "Anchorage: доступна новая версия"
}

func (u *UpstreamInfo) source() string {
	if u.Upstream == "" {
		return "Anchorage (опубликован в реестре)"
	}
	return clip(u.Upstream, 200)
}

func (u *UpstreamInfo) owner() string {
	if u.Owner == "" {
		return ""
	}
	s := "@" + u.Owner
	if u.OwnerName != "" && u.OwnerName != u.Owner {
		s = u.OwnerName + " (@" + u.Owner + ")"
	}
	return clip(s, 120)
}

func (m *Message) upstreamTelegram() string {
	u := m.Upstream
	from, to := u.change()
	var b strings.Builder
	fmt.Fprintf(&b, "<b>%s</b>\n", htmlEscape(u.headline()))
	fmt.Fprintf(&b, "Проект: <b>%s</b>\n", htmlEscape(clip(m.Project, 100)))
	fmt.Fprintf(&b, "%s: <code>%s</code>\n", htmlEscape(u.subject()), htmlEscape(clip(u.Name, 200)))
	fmt.Fprintf(&b, "Источник: <code>%s</code>\n", htmlEscape(u.source()))
	fmt.Fprintf(&b, "Версия: <code>%s</code> → <b><code>%s</code></b>\n", htmlEscape(from), htmlEscape(to))
	if u.AutoImport {
		b.WriteString("Новая версия импортируется автоматически.\n")
	}
	if o := u.owner(); o != "" {
		fmt.Fprintf(&b, "Ответственный: %s\n", htmlEscape(o))
	}
	if l := safeLink(u.UpstreamLink); l != "" {
		fmt.Fprintf(&b, "<a href=\"%s\">Страница версии</a>\n", htmlEscape(l))
	}
	if l := safeLink(m.Link); l != "" {
		fmt.Fprintf(&b, "\n<a href=\"%s\">Открыть в Anchorage</a>", htmlEscape(l))
	}
	return b.String()
}

func (m *Message) upstreamSlack() string {
	u := m.Upstream
	from, to := u.change()
	var b strings.Builder
	fmt.Fprintf(&b, "*%s*\n", slackEscape(u.headline()))
	fmt.Fprintf(&b, "Проект: *%s*\n", slackEscape(clip(m.Project, 100)))
	fmt.Fprintf(&b, "%s: `%s`\n", slackEscape(u.subject()), slackEscape(clip(u.Name, 200)))
	fmt.Fprintf(&b, "Источник: `%s`\n", slackEscape(u.source()))
	fmt.Fprintf(&b, "Версия: `%s` → *`%s`*\n", slackEscape(from), slackEscape(to))
	if u.AutoImport {
		b.WriteString("Новая версия импортируется автоматически.\n")
	}
	if o := u.owner(); o != "" {
		fmt.Fprintf(&b, "Ответственный: %s\n", slackEscape(o))
	}
	if safeLink(u.UpstreamLink) != "" {
		b.WriteString(slackLink(u.UpstreamLink, "Страница версии") + "\n")
	}
	if safeLink(m.Link) != "" {
		b.WriteString(slackLink(m.Link, "Открыть в Anchorage"))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *Message) upstreamBitrix() string {
	u := m.Upstream
	from, to := u.change()
	var b strings.Builder
	fmt.Fprintf(&b, "[B]%s[/B]\n", bbEscape(u.headline()))
	fmt.Fprintf(&b, "Проект: [B]%s[/B]\n", bbEscape(clip(m.Project, 100)))
	fmt.Fprintf(&b, "%s: %s\n", bbEscape(u.subject()), bbEscape(clip(u.Name, 200)))
	fmt.Fprintf(&b, "Источник: %s\n", bbEscape(u.source()))
	fmt.Fprintf(&b, "Версия: %s → [B]%s[/B]\n", bbEscape(from), bbEscape(to))
	if u.AutoImport {
		b.WriteString("Новая версия импортируется автоматически.\n")
	}
	if o := u.owner(); o != "" {
		fmt.Fprintf(&b, "Ответственный: %s\n", bbEscape(o))
	}
	if safeLink(u.UpstreamLink) != "" {
		b.WriteString(bbLink(u.UpstreamLink, "Страница версии") + "\n")
	}
	if safeLink(m.Link) != "" {
		b.WriteString(bbLink(m.Link, "Открыть в Anchorage"))
	}
	return strings.TrimRight(b.String(), "\n")
}

// upstreamLink is the UI page of the watched image repository / package.
func (s *Service) upstreamLink(project string, u *UpstreamInfo) string {
	if u.Kind == store.WatchImage {
		return ArtifactLink(s.externalURL(), project, &store.Artifact{Format: store.FormatDocker, Name: u.Name})
	}
	return ArtifactLink(s.externalURL(), project, &store.Artifact{Format: u.Format, Name: u.Name})
}

// HandleNewVersion delivers upstream_new_version about project projectID
// to every applicable channel (project channels and inherited global
// ones subscribed to the event) and logs each delivery. It returns the
// number of channels the message was sent to. Deduplication (one message
// per watch and version) is the caller's: store.ClaimWatchNotification.
func (s *Service) HandleNewVersion(ctx context.Context, projectID int64, u *UpstreamInfo) (int, error) {
	if u == nil {
		return 0, nil
	}
	p, err := s.d.Store.GetProject(ctx, projectID)
	if err != nil {
		return 0, err
	}
	if u.Owner == "" {
		if o, err := s.d.Store.ProjectOwner(ctx, projectID); err == nil && o != nil {
			u.Owner, u.OwnerName, u.OwnerMail = o.Username, o.DisplayName, o.Email
		}
	}
	chans, err := s.channelsFor(ctx, projectID, EventUpstreamNewVersion)
	if err != nil {
		return 0, err
	}
	msg := &Message{Event: EventUpstreamNewVersion, Project: p.Name, Upstream: u, Summary: map[string]int{}, At: s.Now().UTC(),
		Artifact: ArtifactRef{Format: u.Format, Name: u.Name, Version: u.New, Digest: u.NewDigest}}
	msg.Link = s.upstreamLink(p.Name, u)
	resource := u.Format + ":" + p.Name + "/" + u.Name + " " + u.Current + " → " + u.New
	db := context.WithoutCancel(ctx)
	sent := 0
	for _, ch := range chans {
		err := s.Send(ctx, ch, msg)
		entry := &store.NotifyLogEntry{ChannelID: ch.ID, ChannelName: ch.Name, Type: ch.Type, ProjectID: ch.ProjectID,
			Event: EventUpstreamNewVersion, Artifact: clip(resource, 300), ContextProjectID: &p.ID, Status: store.NotifySent}
		if err != nil {
			entry.Status, entry.Error = store.NotifyFailed, err.Error()
		} else {
			sent++
		}
		if lerr := s.d.Store.AddNotifyLog(db, entry); lerr != nil {
			s.log.Error("notification log", "err", lerr)
		}
	}
	return sent, nil
}

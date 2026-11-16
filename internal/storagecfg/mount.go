package storagecfg

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Check is one step of a connection / mount check.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// MountReport is the result of VerifyMount.
type MountReport struct {
	OK         bool    `json:"ok"`
	Checks     []Check `json:"checks"`
	Error      string  `json:"error,omitempty"`
	FSType     string  `json:"fstype,omitempty"`
	Source     string  `json:"source,omitempty"`
	MountPoint string  `json:"mount_point,omitempty"`
}

func (r *MountReport) add(name string, ok bool, detail string) bool {
	r.Checks = append(r.Checks, Check{Name: name, OK: ok, Detail: detail})
	if !ok && r.Error == "" {
		r.Error = detail
	}
	return ok
}

// mountInfoPath is read to find the filesystem a path lives on (Linux).
var mountInfoPath = "/proc/self/mountinfo"

// mountEntry is one line of /proc/self/mountinfo.
type mountEntry struct {
	MountPoint, FSType, Source string
}

// parseMountInfo parses the mountinfo format (proc(5)):
//
//	36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
func parseMountInfo(r io.Reader) ([]mountEntry, error) {
	var out []mountEntry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		sep := -1
		for i, x := range f {
			if x == "-" && i >= 6 {
				sep = i
				break
			}
		}
		if sep < 0 || len(f) < sep+3 {
			continue
		}
		out = append(out, mountEntry{MountPoint: unescapeMount(f[4]), FSType: f[sep+1], Source: unescapeMount(f[sep+2])})
	}
	return out, sc.Err()
}

// unescapeMount decodes the octal escapes (\040 = space) of mountinfo.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// containingMount returns the mount that holds path (longest mount point
// prefix); later entries win for the same mount point (over-mounts).
func containingMount(entries []mountEntry, path string) (mountEntry, bool) {
	var best mountEntry
	found := false
	for _, e := range entries {
		mp := e.MountPoint
		if mp == path || mp == "/" || strings.HasPrefix(path, strings.TrimRight(mp, "/")+"/") {
			if !found || len(mp) >= len(best.MountPoint) {
				best, found = e, true
			}
		}
	}
	return best, found
}

func isNFS(fstype string) bool {
	return fstype == "nfs" || fstype == "nfs4" || strings.HasPrefix(fstype, "nfs")
}

// VerifyMount checks that path is an NFS mount usable for blobs: it exists
// and is a directory, the filesystem holding it is NFS (from
// /proc/self/mountinfo; elsewhere it must at least be a mount point —
// device ID differs from the parent's), and a probe file can be written,
// read back and deleted. server/export (optional) are compared with the
// mount source and only produce a warning.
func VerifyMount(path, server, export string) MountReport {
	r := MountReport{}
	if path == "" || !filepath.IsAbs(path) {
		r.add("Каталог", false, "укажите абсолютный путь точки монтирования")
		return r
	}
	path = filepath.Clean(path)
	st, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		r.add("Каталог", false, fmt.Sprintf("каталог %s не найден — NFS не смонтирован в контейнер (добавьте том из фрагмента docker-compose или строку fstab)", path))
		return r
	case err != nil:
		r.add("Каталог", false, fmt.Sprintf("нет доступа к %s: %v", path, err))
		return r
	case !st.IsDir():
		r.add("Каталог", false, fmt.Sprintf("%s — не каталог", path))
		return r
	}
	r.add("Каталог", true, path)
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}

	mountOK := false
	if f, err := os.Open(mountInfoPath); err == nil {
		entries, perr := parseMountInfo(f)
		f.Close()
		if e, ok := containingMount(entries, path); perr == nil && ok {
			r.FSType, r.Source, r.MountPoint = e.FSType, e.Source, e.MountPoint
			if isNFS(e.FSType) {
				detail := fmt.Sprintf("%s %s смонтирован в %s", e.FSType, e.Source, e.MountPoint)
				if want := server + ":" + export; server != "" && export != "" && !sameNFSSource(e.Source, server, export) {
					detail += fmt.Sprintf(" (внимание: в настройках указан %s)", want)
				}
				mountOK = r.add("Точка монтирования NFS", true, detail)
			} else {
				r.add("Точка монтирования NFS", false, fmt.Sprintf("каталог находится на файловой системе %s (точка монтирования %s), а не на NFS — смонтируйте экспорт в этот каталог", e.FSType, e.MountPoint))
			}
		} else {
			r.add("Точка монтирования NFS", false, "не удалось определить файловую систему каталога по "+mountInfoPath)
		}
	} else {
		mp, err := isMountPoint(path)
		switch {
		case err != nil:
			r.add("Точка монтирования NFS", false, "не удалось проверить точку монтирования: "+err.Error())
		case !mp:
			r.add("Точка монтирования NFS", false, fmt.Sprintf("каталог %s не является точкой монтирования — NFS не смонтирован", path))
		default:
			r.MountPoint = path
			mountOK = r.add("Точка монтирования NFS", true, "каталог — точка монтирования (тип файловой системы определить не удалось: нет "+mountInfoPath+")")
		}
	}
	if !mountOK {
		return r
	}
	if err := probeDir(path); err != nil {
		r.add("Запись", false, "нет прав на запись в "+path+": "+err.Error()+" — проверьте опцию rw и права экспорта (root_squash, владелец каталога)")
		return r
	}
	r.add("Запись", true, "пробный файл записан, прочитан и удалён")
	r.OK = true
	return r
}

func sameNFSSource(source, server, export string) bool {
	norm := func(s string) string { return strings.TrimRight(s, "/") }
	host, path, ok := strings.Cut(source, ":")
	if !ok {
		return false
	}
	return strings.EqualFold(strings.Trim(host, "[]"), strings.Trim(server, "[]")) && norm(path) == norm(export)
}

// probeDir writes, reads back and deletes a small file in dir.
func probeDir(dir string) error {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	name := filepath.Join(dir, ".anchorage-probe-"+hex.EncodeToString(b))
	data := []byte("anchorage mount probe " + hex.EncodeToString(b))
	if err := os.WriteFile(name, data, 0o600); err != nil {
		return err
	}
	defer os.Remove(name)
	got, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, data) {
		return errors.New("прочитанные данные не совпадают с записанными")
	}
	return os.Remove(name)
}

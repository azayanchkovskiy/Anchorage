package ui

import (
	"os/exec"
	"strings"
	"testing"
)

// The storage admin page (admin-storage.js) follows the same DOM rules as
// app.js and is served from the embedded bundle.
func TestAdminStorageScript(t *testing.T) {
	b, err := files.ReadFile("static/admin-storage.js")
	if err != nil {
		t.Fatalf("admin-storage.js not embedded: %v", err)
	}
	src := string(b)
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "DOMParser", "srcdoc"} {
		if strings.Contains(src, bad) {
			t.Errorf("admin-storage.js uses %s", bad)
		}
	}
	for _, want := range []string{"registerAdminPage({ key: 'storage'", "/api/v1/admin/storage", "shq("} {
		if !strings.Contains(src, want) {
			t.Errorf("admin-storage.js lacks %q", want)
		}
	}
}

// storageHelpers extracts the pure helper block of admin-storage.js.
func storageHelpers(t *testing.T) string {
	t.Helper()
	b, err := files.ReadFile("static/admin-storage.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	start := strings.Index(src, "// ---------- pure helpers")
	end := strings.Index(src, "const MIGRATION_STATES")
	if start < 0 || end < start {
		t.Fatal("helper block not found in admin-storage.js")
	}
	return src[start:end]
}

// The generated NFS snippets: compose YAML, fstab line and the mount
// command (whose values must survive a POSIX shell intact).
func TestAdminStorageNFSSnippets(t *testing.T) {
	script := jsDeclsFrom(t, "static/app.js", "shq") + storageHelpers(t) + `
const cfg = { server: '10.0.0.5', export: '/export/my dir', options: 'nfsvers=4,rw', mount_path: '/data/nfs' };
const out = {
  compose: nfsComposeSnippet(cfg),
  fstab: nfsFstabLine(cfg),
  fstab6: nfsFstabLine({ server: 'fd00::5', export: '/e', options: 'vers=3,rw', mount_path: '/m' }),
  cmd: nfsMountCommand({ server: 'nas', export: "/it's", options: 'nfsvers=4,rw', mount_path: '/data/a b' }),
  def: nfsComposeSnippet({}),
  ls: yamlStr('a\u2028b\u2029c'),
  dash: nfsMountCommand({ server: 'nas', export: '/e', options: 'rw', mount_path: '-rf' }),
  pct: [migrationPercent({ total: 10, copied: 3, skipped: 2, failed: 0 }), migrationPercent({ total: 0, state: 'done' }), migrationPercent(null)],
};
console.log(JSON.stringify(out));
`
	got := runNode(t, script)
	for _, want := range []string{
		`o: \"addr=10.0.0.5,nfsvers=4,rw\"`,
		`device: \":/export/my dir\"`,
		`- type: volume\n        source: anchorage-nfs\n        target: \"/data/nfs\"`,
		`"ls":"\"a\\u2028b\\u2029c\""`,
		`mkdir -p -- '-rf'`,
		`-- 'nas:/e' '-rf'`,
		`10.0.0.5:/export/my\\040dir  /data/nfs  nfs4  nfsvers=4,rw,_netdev  0  0`,
		`[fd00::5]:/e  /m  nfs  vers=3,rw,_netdev`,
		`addr=nfs.example.local`,
		`"pct":[50,100,0]`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("snippet output lacks %s:\n%s", want, got)
		}
	}
	// The mount command parses back into the intended words.
	cmdScript := jsDeclsFrom(t, "static/app.js", "shq") + storageHelpers(t) + `
console.log(nfsMountCommand({ server: 'nas', export: "/it's", options: 'nfsvers=4,rw', mount_path: '/data/a b' }));
`
	cmd := strings.TrimSpace(runNode(t, cmdScript))
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not installed")
	}
	// Replace sudo/mkdir/mount with printf to see the words.
	probe := strings.NewReplacer("sudo mkdir -p", "printf '<%s>\\n'", "sudo mount", "printf '<%s>\\n'").Replace(cmd)
	out, err := exec.Command(sh, "-c", probe).CombinedOutput()
	if err != nil {
		t.Fatalf("sh: %v\n%s", err, out)
	}
	for _, want := range []string{"</data/a b>", "<nas:/it's>", "<nfsvers=4,rw>", "<nfs4>", "<-->"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("mount command words: missing %s in\n%s\n(command: %s)", want, out, cmd)
		}
	}
}

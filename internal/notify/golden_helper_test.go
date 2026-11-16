package notify

import "time"

func f64(v float64) *float64 { return &v }

// goldenMessage is a message with hostile content in every field.
func goldenMessage() *Message {
	return &Message{
		Event:   EventScanVulnerable,
		Project: "team<&>",
		Artifact: ArtifactRef{Format: "docker", Name: "app/<b>web</b>", Version: "sha256:0123456789abcdef0123",
			Digest: "sha256:0123456789abcdef0123", Tags: []string{"v1.0", "[url=x]"}},
		Summary:  map[string]int{"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 0},
		Total:    3,
		MaxScore: f64(9.8),
		MinScore: 7,
		Vulns: []VulnItem{
			{ID: "CVE-2024-0001", Score: f64(9.8), Severity: "CRITICAL", Package: "openssl<script>", Installed: "1.1", Fixed: "1.2", URL: "https://nvd.example/CVE?a=1&b=2|x>y"},
			{ID: "GHSA-[b]x", Score: f64(7.5), Severity: "HIGH", Package: "lib*bold*`code`", Installed: "2.0", URL: "javascript:alert(1)"},
			{ID: "CVE-2024-0003", Score: nil, Severity: "HIGH", Package: "z", Installed: "3"},
		},
		Link: "https://registry.example/#/projects/team/images?repo=app&digest=sha256:01",
		At:   time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC),
	}
}

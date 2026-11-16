package notify

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update)", err)
	}
	if string(want) != string(got) {
		t.Fatalf("%s mismatch\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

// Golden outputs of every platform with hostile names (HTML / mrkdwn /
// BB-code injection, javascript: links).
func TestGoldenFormats(t *testing.T) {
	m := goldenMessage()
	golden(t, "telegram.golden", []byte(m.TelegramText()))
	golden(t, "slack.golden", []byte(m.SlackText()))
	golden(t, "slack_payload.golden", m.SlackPayload())
	golden(t, "bitrix.golden", []byte(m.BitrixText()))
	golden(t, "webhook.golden", m.WebhookBody())

	pb := goldenMessage()
	pb.Event, pb.Reason, pb.Principal = EventPolicyBlock, "2 уязвимостей уровня HIGH и выше", "robot$team+ci<x>"
	pb.Artifact = ArtifactRef{Format: "pypi", Name: "requests", Version: "2.0"}
	golden(t, "telegram_policy_block.golden", []byte(pb.TelegramText()))

	test := &Message{Test: true, Event: EventTest, Project: "p", Summary: map[string]int{}}
	golden(t, "telegram_test.golden", []byte(test.TelegramText()))
}

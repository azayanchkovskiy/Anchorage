package store

import "testing"

func TestEffectiveQuota(t *testing.T) {
	defer SetDefaultProjectQuota(DefaultProjectQuotaBytes)
	if got := (&Project{}).EffectiveQuota(); got != 100<<30 {
		t.Fatalf("default: %d", got)
	}
	if got := (&Project{QuotaBytes: 5}).EffectiveQuota(); got != 5 {
		t.Fatalf("explicit: %d", got)
	}
	if got := (&Project{QuotaBytes: -1}).EffectiveQuota(); got != 0 {
		t.Fatalf("unlimited: %d", got)
	}
	SetDefaultProjectQuota(-1)
	if got := (&Project{}).EffectiveQuota(); got != 0 {
		t.Fatalf("default disabled: %d", got)
	}
}

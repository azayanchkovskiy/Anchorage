package composer

import (
	"sort"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	in := []string{"2.0.0", "dev-main", "1.10.0", "v1.2.0", "1.2.0-RC1", "1.2.0-beta2", "1.2.0-beta10", "1.2.0-alpha1", "1.2", "1.2.0-patch1", "1.9.x-dev"}
	sort.SliceStable(in, func(i, j int) bool { return CompareVersions(in[i], in[j]) < 0 })
	want := []string{"dev-main", "1.2.0-alpha1", "1.2.0-beta2", "1.2.0-beta10", "1.2.0-RC1", "v1.2.0", "1.2", "1.2.0-patch1", "1.9.x-dev", "1.10.0", "2.0.0"}
	for i := range want {
		if in[i] != want[i] {
			t.Fatalf("got %v\nwant %v", in, want)
		}
	}
	if CompareVersions("v1.2.0", "1.2") != 0 {
		t.Fatal("v1.2.0 == 1.2")
	}
}

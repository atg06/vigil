package deps

import (
	"encoding/json"
	"testing"
)

// OZ-013: semver / PEP 440 edge cases.
func TestOZ013_SemverEdgeCases(t *testing.T) {
	less := [][2]string{
		{"1.0.0-alpha", "1.0.0-alpha.1"}, {"1.0.0-alpha.1", "1.0.0-alpha.beta"}, {"1.0.0-alpha.beta", "1.0.0-beta"},
		{"1.0.0-beta.2", "1.0.0-beta.11"}, {"1.0.0-beta.11", "1.0.0-rc.1"}, {"1.0.0-rc.1", "1.0.0"},
		{"1.0.0-2", "1.0.0-10"}, {"1.9.0", "1.10.0"}, {"v1.2.3", "1.2.4"}, {"1.2", "1.2.1"}, {"0.9.9", "1.0"},
		{"v0.0.0-20210101000000-aaaaaaaaaaaa", "v0.0.0-20220101000000-bbbbbbbbbbbb"},
		{"1.0.0-rc-1", "1.0.0-rc-2"}, {"2.0.0-0", "2.0.0-a"},
	}
	for _, c := range less {
		if CompareSemver(c[0], c[1]) != -1 || CompareSemver(c[1], c[0]) != 1 {
			t.Errorf("want %s < %s (got %d / %d)", c[0], c[1], CompareSemver(c[0], c[1]), CompareSemver(c[1], c[0]))
		}
	}
	eq := [][2]string{{"1.2", "1.2.0"}, {"v1.2.3", "1.2.3"}, {"1.2.3+build.5", "1.2.3+build.9"}, {"V2.0.0", "2.0.0"}, {" 1.0.0 ", "1.0.0"}}
	for _, c := range eq {
		if CompareSemver(c[0], c[1]) != 0 {
			t.Errorf("want %s == %s", c[0], c[1])
		}
	}
	// must not panic on junk
	for _, j := range []string{"", "v", ".", "..", "-", "1..2", "99999999999999999999.0.0", "abc", "1.2.3-", "+", "1.x"} {
		_ = CompareSemver(j, "1.0.0")
		_ = CompareSemver("1.0.0", j)
		_ = ComparePEP440(j, "1.0")
		_ = ComparePEP440("1.0", j)
	}
}

func TestOZ013_PEP440EdgeCases(t *testing.T) {
	order := []string{"1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1.dev1", "1.0.post1", "1.0.1", "1!0.1"}
	for i := 0; i+1 < len(order); i++ {
		if ComparePEP440(order[i], order[i+1]) != -1 || ComparePEP440(order[i+1], order[i]) != 1 {
			t.Errorf("want %s < %s", order[i], order[i+1])
		}
	}
	for _, c := range [][2]string{{"1.0", "1.0.0"}, {"1.0c1", "1.0rc1"}, {"1.0-1", "1.0.post1"}, {"1.0.0+local.1", "1.0"}, {"v1.0", "1.0"}, {"1.0ALPHA1", "1.0a1"}} {
		if ComparePEP440(c[0], c[1]) != 0 {
			t.Errorf("want %s == %s", c[0], c[1])
		}
	}
}

func TestOZ013_RangeBoundaries(t *testing.T) {
	var r Record
	js := `{"id":"X-1","affected":[{"package":{"ecosystem":"Go","name":"m"},"ranges":[{"type":"SEMVER","events":[
		{"introduced":"1.0.0"},{"fixed":"1.2.0"},{"introduced":"2.0.0"},{"last_affected":"2.1.0"}]}]}]}`
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{"0.9.9": false, "1.0.0": true, "1.1.9": true, "1.2.0": false, "1.5.0": false, "2.0.0": true, "2.1.0": true, "2.1.1": false, "1.0.0-rc.1": false, "1.2.0-rc.1": true}
	for v, want := range cases {
		if _, hit := affects(&r, "Go", "m", v); hit != want {
			t.Errorf("version %s: hit=%v want %v", v, hit, want)
		}
	}
}

package datapath

import "testing"

func TestParseQueues(t *testing.T) {
	const two = "  100  12345     3 2   128     5     1       99  1\n  101  12345     0 2   128     0     2        4  1\n"
	if w, d, err := parseQueues([]byte(two)); err != nil || w != 3 || d != 8 {
		t.Error(w, d, err)
	}
	if w, d, err := parseQueues(nil); err != nil || w != 0 || d != 0 {
		t.Error(w, d, err)
	}
	for _, bad := range []string{"1 2 3\n", "1 2 x 4 5 6 7 8 9\n"} {
		if _, _, err := parseQueues([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

package consumer

import "testing"

func TestPlanWebhooks(t *testing.T) {
	cases := []struct {
		prev, next string
		want       []string
	}{
		{"T0", "T1", nil},
		{"T1", "T2", nil},
		{"T1", "T3", []string{"T3"}},
		{"T2", "T3", []string{"T3"}},
		{"T3", "T3", nil},
		{"T3", "T4", []string{"T4"}},
		{"T1", "T4", []string{"T4"}},
		{"", "T4", []string{"T4"}},
		{"T4", "T3", nil},
	}
	for _, tc := range cases {
		got := planWebhooks(tc.prev, tc.next)
		if len(got) != len(tc.want) {
			t.Fatalf("planWebhooks(%q,%q)=%v want %v", tc.prev, tc.next, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("planWebhooks(%q,%q)=%v want %v", tc.prev, tc.next, got, tc.want)
			}
		}
	}
}

func TestConfidence(t *testing.T) {
	if confidence("T0") != 10 || confidence("T2") != 50 || confidence("T4") != 95 {
		t.Fatal("unexpected confidence mapping")
	}
}

package main

import "testing"

func TestNativeBudget(t *testing.T) {
	for _, test := range []struct{ available, requested, want int }{
		{1, 1, 1}, {2, 2, 1}, {3, 3, 1}, {4, 4, 2}, {8, 8, 2},
		{128, 128, 2}, {8, 1, 1}, {2, 128, 1}, {4, 128, 2}, {8, 2, 2},
	} {
		if got := nativeBudget(test.available, test.requested); got != test.want {
			t.Errorf("available=%d requested=%d: got %d, want %d", test.available, test.requested, got, test.want)
		}
	}
}

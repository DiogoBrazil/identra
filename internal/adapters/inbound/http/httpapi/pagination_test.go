package httpapi

import (
	"net/http/httptest"
	"testing"
)

func TestPageLimit(t *testing.T) {
	for query, want := range map[string]int{
		"": 25, "limit=1": 1, "limit=25": 25, "limit=100": 100,
		"limit=0": 0, "limit=-1": 0, "limit=101": 0, "limit=500": 0,
		"limit=%zz": 0, "limit=": 0, "limit=abc": 0, "limit=2&limit=3": 0, "limit=999999999999999999999": 0,
	} {
		w := httptest.NewRecorder()
		got, ok := PageLimit(w, httptest.NewRequest("GET", "/?"+query, nil))
		if got != want || ok != (want != 0) || !ok && w.Code != 400 {
			t.Errorf("%q got %d ok=%v status=%d", query, got, ok, w.Code)
		}
	}
}

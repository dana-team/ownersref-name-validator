package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestConnRecycling(t *testing.T) {
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	req := func(age time.Duration) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		return r.WithContext(context.WithValue(r.Context(), connStartKey{}, time.Now().Add(-age)))
	}
	tests := []struct {
		name      string
		maxAge    time.Duration
		age       time.Duration
		draining  bool
		wantClose bool
	}{
		{"young connection", time.Minute, time.Second, false, false},
		{"old connection", time.Minute, 2 * time.Minute, false, true},
		{"recycling disabled", 0, time.Hour, false, false},
		{"draining closes young connection", time.Minute, time.Second, true, true},
		{"draining with recycling disabled", 0, time.Second, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var d atomic.Bool
			d.Store(tt.draining)
			rec := httptest.NewRecorder()
			withConnRecycling(noop, tt.maxAge, &d).ServeHTTP(rec, req(tt.age))
			if got := rec.Header().Get("Connection") == "close"; got != tt.wantClose {
				t.Fatalf("Connection: close = %v, want %v", got, tt.wantClose)
			}
		})
	}
}

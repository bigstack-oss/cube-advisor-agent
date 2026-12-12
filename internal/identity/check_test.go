package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bigstack-oss/cube-advisor-agent/pkg/enrollproto"
)

// behaviour: ENROL-R2c
// Check asks the check endpoint, never the enrol one, and names the reason a
// token is refused.
func TestCheckSaysWhyATokenIsRefusedWithoutUsingIt(t *testing.T) {
	for reason, want := range map[string]string{
		enrollproto.ReasonExpired:   "it has expired",
		enrollproto.ReasonUsed:      "it was already used",
		enrollproto.ReasonWithdrawn: "it was withdrawn",
	} {
		var paths []string
		var got enrollproto.CheckRequest
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			_ = json.NewDecoder(r.Body).Decode(&got)
			if r.Header.Get("Authorization") != "Bearer tok" {
				t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(enrollproto.Refusal{Error: enrollproto.RefusedToken, Reason: reason})
		}))
		err := (&Enroller{BaseURL: srv.URL, HTTPClient: srv.Client()}).Check(context.Background(), "prod-01", "n1", "tok")
		srv.Close()
		if len(paths) != 1 || paths[0] != enrollproto.CheckPath {
			t.Fatalf("%s: requests = %v, want one to %s", reason, paths, enrollproto.CheckPath)
		}
		if got.ClusterID != "prod-01" || got.NodeID != "n1" || got.ProtocolVersion == 0 {
			t.Errorf("%s: check request = %+v", reason, got)
		}
		var refused *TokenRefusedError
		if !errors.As(err, &refused) || !errors.Is(err, ErrTokenRejected) {
			t.Fatalf("%s: err = %v, want a TokenRefusedError", reason, err)
		}
		if msg := err.Error(); !strings.Contains(msg, want) || !strings.Contains(msg, "Ask for a fresh one") {
			t.Errorf("%s: %q does not say why and to ask for a fresh one", reason, msg)
		}
	}
}

// behaviour: ENROL-R2c
func TestCheckAcceptsAUsableToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	if err := (&Enroller{BaseURL: srv.URL, HTTPClient: srv.Client()}).Check(context.Background(), "c", "n", "tok"); err != nil {
		t.Fatalf("err = %v", err)
	}
}

// An Advisor without the check says so, so the caller can enrol as before.
func TestCheckOnAnAdvisorThatPredatesIt(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	err := (&Enroller{BaseURL: srv.URL, HTTPClient: srv.Client()}).Check(context.Background(), "c", "n", "tok")
	if !errors.Is(err, ErrCheckUnsupported) {
		t.Fatalf("err = %v, want ErrCheckUnsupported", err)
	}
}

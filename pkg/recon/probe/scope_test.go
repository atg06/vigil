package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/scope"
)

// OZ-002 (via OZ-009): a redirect from an in-scope host to an out-of-scope host
// must never be requested.
func TestOZ009_RedirectToOutOfScopeHostIsNotFollowed(t *testing.T) {
	var hits int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer outside.Close()
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL+"/secret", http.StatusFound)
	}))
	defer inside.Close()

	// scope: only the "inside" port on 127.0.0.1 is... scopes are host-based, so use
	// 127.0.0.1 vs localhost to tell the two servers apart.
	g := scope.Guard{Scope: scope.Parse([]string{"127.0.0.1"})}
	inURL := inside.URL
	outURL := strings.Replace(outside.URL, "127.0.0.1", "localhost", 1)
	inside.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outURL+"/secret", http.StatusFound)
	})
	res, errs := ProbeAllGuarded(context.Background(), []string{inURL}, core.Options{Timeout: 2 * time.Second}, nil, g.Check)
	if len(errs) != 0 || len(res) != 1 {
		t.Fatalf("res=%v errs=%v", res, errs)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("out-of-scope redirect target was requested")
	}
	if res[0].Status != 302 || !strings.HasPrefix(res[0].FinalURL, inURL) {
		t.Fatalf("want the 302 itself as final answer, got %d %s", res[0].Status, res[0].FinalURL)
	}
	// an unguarded probe does follow (control)
	res2, _ := ProbeAll(context.Background(), []string{inURL}, core.Options{Timeout: 2 * time.Second}, nil)
	if len(res2) != 1 || atomic.LoadInt32(&hits) == 0 {
		t.Fatal("control: unguarded probe should follow the redirect")
	}
}

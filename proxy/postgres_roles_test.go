package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"go.majorcontext.com/gatekeeper/credentialsource"
)

const roleTestHost = "ep-foo-123.aws.neon.tech"

type fakeNeonBranchAPI struct {
	mu              sync.Mutex
	branch          string
	password        string
	down            bool
	passwordLookups int
}

func (f *fakeNeonBranchAPI) set(branch, password string, down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.branch, f.password, f.down = branch, password, down
}

func (f *fakeNeonBranchAPI) lookups() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.passwordLookups
}

func (f *fakeNeonBranchAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.down:
		w.WriteHeader(http.StatusServiceUnavailable)
	case strings.HasSuffix(r.URL.Path, "/endpoints"):
		fmt.Fprintf(w, `{"endpoints":[{"id":"ep-foo-123","branch_id":%q}]}`, f.branch)
	case strings.HasSuffix(r.URL.Path, "/connection_uri"):
		f.passwordLookups++
		fmt.Fprintf(w, `{"uri":"postgresql://role:%s@db/appdb"}`, f.password)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestPostgresBranchRoles(t *testing.T) {
	prod := PostgresBranchRoles{Branch: "br-prod", Roles: []string{"app_ro"}}
	prodLogOnly := PostgresBranchRoles{Branch: "br-prod", Roles: []string{"app_ro"}, LogOnly: true}
	devLogOnly := PostgresBranchRoles{Branch: "br-dev", Roles: []string{"app_ro"}, LogOnly: true}
	warm := func(t *testing.T, r *credentialsource.NeonResolver, user string) {
		t.Helper()
		if _, err := r.ResolvePassword(context.Background(), roleTestHost, user, "appdb"); err != nil {
			t.Fatalf("warm password cache: %v", err)
		}
	}

	tests := []struct {
		name          string
		rules         []PostgresBranchRoles
		branch        string
		host          string
		user          string
		params        map[string]string
		prepare       func(*testing.T, *fakeNeonBranchAPI, *credentialsource.NeonResolver)
		wantDenied    string
		wantWouldDeny string
		wantStatus    int
		wantLookups   int
	}{
		{name: "allowed role", rules: []PostgresBranchRoles{prod}, branch: "br-prod", user: "app_ro", wantLookups: 1},
		{name: "allowed role, pooled host", rules: []PostgresBranchRoles{prod}, branch: "br-prod", host: "ep-foo-123-pooler.aws.neon.tech", user: "app_ro", wantLookups: 1},
		{name: "other role", rules: []PostgresBranchRoles{prod}, branch: "br-prod", user: "app_rw", wantDenied: `role "app_rw" is not allowed for this branch`, wantStatus: 403},
		{name: "other role, pooled host", rules: []PostgresBranchRoles{prod}, branch: "br-prod", host: "ep-foo-123-pooler.aws.neon.tech", user: "app_rw", wantDenied: `role "app_rw" is not allowed for this branch`, wantStatus: 403},
		{name: "role names are case-sensitive", rules: []PostgresBranchRoles{prod}, branch: "br-prod", user: "APP_RO", wantDenied: `role "APP_RO" is not allowed for this branch`, wantStatus: 403},
		{name: "branch without a rule", rules: []PostgresBranchRoles{prod}, branch: "br-dev", user: "app_rw", params: map[string]string{"role": "owner"}, wantLookups: 1},
		{name: "role startup parameter", rules: []PostgresBranchRoles{prod}, branch: "br-prod", user: "app_ro", params: map[string]string{"Role": "owner"}, wantDenied: `role "owner" is not allowed for this branch`, wantStatus: 403},
		{name: "session_authorization startup parameter", rules: []PostgresBranchRoles{prod}, branch: "br-prod", user: "app_ro", params: map[string]string{"session_authorization": "owner"}, wantDenied: `role "owner" is not allowed for this branch`, wantStatus: 403},
		{name: "log only", rules: []PostgresBranchRoles{prodLogOnly}, branch: "br-prod", user: "app_rw", wantWouldDeny: `role "app_rw" is not allowed on branch "br-prod"`, wantLookups: 1},
		{
			name: "unknown branch, enforcing", rules: []PostgresBranchRoles{devLogOnly, prod}, branch: "br-prod", user: "app_ro",
			prepare: func(t *testing.T, api *fakeNeonBranchAPI, r *credentialsource.NeonResolver) {
				api.set("br-prod", "real-password", true)
			},
			wantDenied: `role "app_ro" is not allowed: cannot determine the branch of this host`, wantStatus: 502,
		},
		{
			name: "unknown branch, log only, password cached", rules: []PostgresBranchRoles{prodLogOnly}, branch: "br-prod", user: "app_ro",
			prepare: func(t *testing.T, api *fakeNeonBranchAPI, r *credentialsource.NeonResolver) {
				warm(t, r, "app_ro")
				r.InvalidatePassword(roleTestHost, "another_role", "appdb")
				api.set("br-prod", "real-password", true)
			},
			wantWouldDeny: `role "app_ro" is not allowed: cannot determine the branch of this host`, wantLookups: 1,
		},
		{
			name: "cached password, role not allowed", rules: []PostgresBranchRoles{prod}, branch: "br-prod", user: "app_rw",
			prepare: func(t *testing.T, api *fakeNeonBranchAPI, r *credentialsource.NeonResolver) {
				warm(t, r, "app_rw")
			},
			wantDenied: `role "app_rw" is not allowed for this branch`, wantStatus: 403, wantLookups: 1,
		},
		{
			name: "endpoint moved to a limited branch, found on retry", rules: []PostgresBranchRoles{prod}, branch: "br-dev", user: "app_rw",
			prepare: func(t *testing.T, api *fakeNeonBranchAPI, r *credentialsource.NeonResolver) {
				api.set("br-dev", "old-password", false)
				warm(t, r, "app_rw")
				api.set("br-prod", "real-password", false)
			},
			wantDenied: `role "app_rw" is not allowed for this branch`, wantStatus: 403, wantLookups: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host := tt.host
			if host == "" {
				host = roleTestHost
			}
			api := &fakeNeonBranchAPI{branch: tt.branch, password: "real-password"}
			apiServer := httptest.NewServer(api)
			t.Cleanup(apiServer.Close)
			neon := &credentialsource.NeonResolver{
				APIKey: credentialsource.NewStaticSource("k"), Project: "proj", BaseURL: apiServer.URL,
			}
			limited, err := NewRoleLimitedPostgresResolver(neon, tt.rules)
			if err != nil {
				t.Fatal(err)
			}

			fake := startFakePostgres(t, host, tt.user, "real-password")
			p, ca := newTestProxyWithCA(t)
			p.SetUpstreamCAs(fake.certPool)
			p.SetAuthToken("run-token")
			p.SetPostgresResolver("*.neon.tech", limited)
			logged := make(chan RequestLogData, 1)
			p.SetLogger(func(d RequestLogData) { logged <- d })
			policy := make(chan PolicyLogData, 2)
			p.SetPolicyLogger(func(d PolicyLogData) { policy <- d })
			srv := newTestPostgresListener(t, p)
			srv.dialUpstream = func(context.Context, string) (string, error) { return fake.addr, nil }
			if tt.prepare != nil {
				tt.prepare(t, api, neon)
			}

			conn, err := connectThroughGatekeeper(t, srv, caTrustPool(t, ca), host, tt.user, "appdb", "run-token", tt.params)
			if tt.wantDenied == "" {
				if err != nil {
					t.Fatalf("connect: %v", err)
				}
				_ = conn.Close(context.Background())
			} else {
				if err == nil {
					_ = conn.Close(context.Background())
					t.Fatal("connect succeeded, want the role refused")
				}
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "28000" || pgErr.Message != tt.wantDenied {
					t.Fatalf("error = %v, want 28000 %q", err, tt.wantDenied)
				}
			}

			var entry RequestLogData
			select {
			case entry = <-logged:
			case <-time.After(5 * time.Second):
				t.Fatal("no request log entry")
			}
			if entry.Denied != (tt.wantDenied != "") || entry.WouldDenyReason != tt.wantWouldDeny {
				t.Errorf("log Denied = %v, WouldDenyReason = %q, want %v, %q", entry.Denied, entry.WouldDenyReason, tt.wantDenied != "", tt.wantWouldDeny)
			}
			if tt.wantStatus != 0 && entry.StatusCode != tt.wantStatus {
				t.Errorf("log StatusCode = %d, want %d", entry.StatusCode, tt.wantStatus)
			}
			if tt.wantStatus == 403 && !strings.Contains(entry.DenyReason, `on branch "br-prod"`) {
				t.Errorf("log DenyReason = %q, want it to name the branch", entry.DenyReason)
			}
			select {
			case d := <-policy:
				if tt.wantDenied == "" && tt.wantWouldDeny == "" {
					t.Errorf("unexpected policy log entry %+v", d)
				} else if d.NonBlocking != (tt.wantWouldDeny != "") {
					t.Errorf("policy log NonBlocking = %v, want %v", d.NonBlocking, tt.wantWouldDeny != "")
				}
			default:
				if tt.wantDenied != "" || tt.wantWouldDeny != "" {
					t.Error("no policy log entry")
				}
			}
			if got := api.lookups(); got != tt.wantLookups {
				t.Errorf("password lookups = %d, want %d", got, tt.wantLookups)
			}
		})
	}
}

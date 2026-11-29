// Copyright 2026 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package controllers_test

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beego/beego/v2/server/web/context"
	"github.com/beego/beego/v2/server/web/session"
	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"github.com/casdoor/casdoor/authz"
	"github.com/casdoor/casdoor/controllers"
	"github.com/casdoor/casdoor/edition"
	"github.com/casdoor/casdoor/object"
	"github.com/casdoor/casdoor/routers"
	"github.com/xorm-io/xorm"
)

const (
	editionTenantA = "edition-fixture-a"
	editionTenantB = "edition-fixture-b"
)

func TestCerberusSecurityEditionAuthorization(t *testing.T) {
	t.Setenv("license", "")
	t.Setenv("enableErrorMask2", "false")
	t.Setenv("isDemoMode", "false")
	if got := edition.Get(); got != edition.Community {
		t.Fatalf("edition = %q, want %q", got, edition.Community)
	}

	seedEditionAuthorizationUsers(t)
	t.Run("reports", testEditionReportAuthorization)
	t.Run("api-filter", testEditionApiFilterAuthorization)
}

func seedEditionAuthorizationUsers(t *testing.T) {
	t.Helper()

	// The fixture and the application's adapter use separate connections to this in-memory database.
	dsn := "file:d3-authz-" + rand.Text() + "?mode=memory&cache=shared&_pragma=busy_timeout%285000%29"
	t.Setenv("driverName", "sqlite")
	t.Setenv("dataSourceName", dsn)
	t.Setenv("dbName", "d3_authorization_fixture")
	t.Setenv("tableNamePrefix", "")
	t.Setenv("RUNNING_IN_DOCKER", "false")
	fixture, err := xorm.NewEngine("sqlite", dsn)
	if err != nil {
		t.Fatalf("create SQLite fixture: %v", err)
	}
	t.Cleanup(func() {
		if err := fixture.Close(); err != nil {
			t.Errorf("close SQLite fixture: %v", err)
		}
	})
	if err := fixture.Sync2(&object.User{}, &object.ThirdPartyLink{}, &object.Permission{}, &object.Session{},
		&object.Provider{}, &object.Webhook{}, &object.Record{}); err != nil {
		t.Fatalf("create fixture tables: %v", err)
	}

	object.InitAdapter()
	for _, user := range []*object.User{
		{Owner: editionTenantA, Name: "member", Id: "edition-member"},
		{Owner: editionTenantA, Name: "admin", Id: "edition-admin-a", IsAdmin: true},
		{Owner: editionTenantB, Name: "admin", Id: "edition-admin-b", IsAdmin: true},
	} {
		if _, err := fixture.Insert(user); err != nil {
			t.Fatalf("insert fixture user: %v", err)
		}
		loaded, err := object.GetUser(user.GetId())
		if err != nil || loaded == nil || loaded.GetId() != user.GetId() || loaded.IsAdmin != user.IsAdmin {
			t.Fatalf("verify fixture user %q through application adapter: %v", user.GetId(), err)
		}
	}
}

func testEditionReportAuthorization(t *testing.T) {
	actors := []struct {
		name    string
		userID  string
		allowed bool
	}{
		{"anonymous", "", false},
		{"same-org-member", editionTenantA + "/member", false},
		{"foreign-org-admin", editionTenantB + "/admin", false},
		{"same-org-admin", editionTenantA + "/admin", true},
	}
	for _, feature := range []string{edition.FeatureGovernance, edition.FeatureComplianceReport, edition.FeatureSecurityOverview} {
		for _, actor := range actors {
			t.Run(feature+"/"+actor.name, func(t *testing.T) {
				request := httptest.NewRequest(http.MethodGet, "/?owner="+editionTenantA, nil)
				recorder := httptest.NewRecorder()
				ctx := context.NewContext()
				ctx.Reset(recorder, request)
				ctx.Input.SetData("currentUserId", actor.userID)
				controller := &controllers.ApiController{}
				controller.Init(ctx, "ApiController", "", controller)

				owner, allowed := controllers.RequireEnterpriseAdminForTest(controller, feature)
				if actor.allowed {
					if !allowed || owner != editionTenantA || ctx.ResponseWriter.Started {
						t.Fatalf("owning admin authorization returned owner %q, allowed=%t, response started=%t", owner, allowed, ctx.ResponseWriter.Started)
					}
					return
				}
				if allowed || owner != "" {
					t.Fatalf("unexpected report authorization for owner %q (allowed=%t)", owner, allowed)
				}
				assertEditionUnauthorized(t, recorder)
			})
		}
	}
}

func testEditionApiFilterAuthorization(t *testing.T) {
	// Leave API grants empty so the cases exercise the administrator's ownership check.
	policyModel, err := model.NewModelFromString(`
[request_definition]
r = subOwner, subName, method, urlPath, objOwner, objName
[policy_definition]
p = subOwner, subName, method, urlPath, objOwner, objName
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.subOwner == p.subOwner && r.objOwner == p.objOwner
`)
	if err != nil {
		t.Fatalf("create fixture API model: %v", err)
	}
	enforcer, err := casbin.NewEnforcer(policyModel)
	if err != nil {
		t.Fatalf("create fixture API enforcer: %v", err)
	}
	previous := authz.Enforcer
	authz.Enforcer = enforcer
	t.Cleanup(func() { authz.Enforcer = previous })

	provider, err := session.GetProvider("memory")
	if err != nil {
		t.Fatalf("get in-memory session provider: %v", err)
	}
	const userID = editionTenantA + "/admin"
	requests := []struct {
		path        string
		targetName  string
		deniedOwner string
		body        string
	}{
		{"/api/add-policy", "enforcer", editionTenantB, `{"ptype":"g","v0":"fixture-user","v1":"fixture-role"}`},
		{"/api/update-policy", "enforcer", editionTenantB, `[{"ptype":"g","v0":"fixture-user","v1":"old-role"},{"ptype":"g","v0":"fixture-user","v1":"fixture-role"}]`},
		{"/api/rotate-cert", "fixture-cert", "admin", ""},
	}
	for _, tt := range requests {
		name := strings.TrimPrefix(tt.path, "/api/")
		for _, target := range []struct {
			name    string
			owner   string
			allowed bool
		}{
			{name, tt.deniedOwner, false},
			{name + "-own-org", editionTenantA, true},
		} {
			t.Run(target.name, func(t *testing.T) {
				targetID := target.owner + "/" + tt.targetName
				request := httptest.NewRequest(http.MethodPost, tt.path+"?id="+targetID, strings.NewReader(tt.body))
				request.Header.Set("Content-Type", "application/json")
				recorder := httptest.NewRecorder()
				ctx := context.NewContext()
				ctx.Reset(recorder, request)
				ctx.Input.RequestBody = []byte(tt.body)

				sid := rand.Text()
				store, err := provider.SessionRead(request.Context(), sid)
				if err != nil {
					t.Fatalf("create fixture session: %v", err)
				}
				t.Cleanup(func() {
					if err := provider.SessionDestroy(request.Context(), sid); err != nil {
						t.Errorf("destroy fixture session: %v", err)
					}
				})
				if err := store.Set(request.Context(), "username", userID); err != nil {
					t.Fatalf("set fixture session user: %v", err)
				}
				ctx.Input.CruSession = store

				routers.ApiFilter(ctx)
				if got := ctx.Input.GetData("currentUserId"); got != userID {
					t.Fatalf("filter subject = %q, want %q", got, userID)
				}
				if target.allowed {
					// Beego stops before the handler if the filter writes a response.
					if ctx.ResponseWriter.Started || recorder.Body.Len() != 0 {
						t.Fatalf("filter stopped the owning admin for %q with response %q", targetID, recorder.Body.String())
					}
					return
				}
				assertEditionUnauthorized(t, recorder)
			})
		}
	}
}

func assertEditionUnauthorized(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()

	var response controllers.Response
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("expected authorization denial response: %v", err)
	}
	if response.Status != "error" || response.Code != "" || response.Msg != "Unauthorized operation" {
		t.Fatalf("got status %q, code %q, message %q, want Unauthorized operation", response.Status, response.Code, response.Msg)
	}
}

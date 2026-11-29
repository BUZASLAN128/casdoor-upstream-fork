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

// Modified by Cerberus (2026-11-29): six features are allowed without a license; the rest keep the license check.
// See codex/casdoor-security-edition-unlock-20261129.

package controllers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beego/beego/v2/server/web/context"
	"github.com/casdoor/casdoor/util"
)

var RequireEnterpriseAdminForTest = (*ApiController).requireEnterpriseAdmin

func TestCerberusSecurityGroupingPolicyHandlersPassEditionCheck(t *testing.T) {
	t.Setenv("license", "")
	t.Setenv("enableErrorMask2", "false")

	const id = "invalid-enforcer-id"
	// An invalid identifier reaches the object layer without opening a database.
	_, _, idErr := util.GetOwnerAndNameFromIdWithError(id)
	if idErr == nil {
		t.Fatal("test requires an invalid enforcer ID")
	}

	tests := []struct {
		path   string
		body   string
		handle func(*ApiController)
	}{
		{
			path:   "/api/add-policy",
			body:   `{"ptype":"g","v0":"user","v1":"role"}`,
			handle: (*ApiController).AddPolicy,
		},
		{
			path:   "/api/update-policy",
			body:   `[{"ptype":"g","v0":"user","v1":"old-role"},{"ptype":"g","v0":"user","v1":"role"}]`,
			handle: (*ApiController).UpdatePolicy,
		},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, tt.path+"?id="+id, nil)
			recorder := httptest.NewRecorder()
			ctx := context.NewContext()
			ctx.Reset(recorder, request)
			ctx.Input.RequestBody = []byte(tt.body)
			controller := &ApiController{}
			controller.Init(ctx, "ApiController", "", controller)
			tt.handle(controller)

			var response Response
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if response.Status != "error" || response.Code == editionRequiredCode || response.Msg != idErr.Error() {
				t.Fatalf("got status %q, code %q, message %q, want enforcer ID validation error %q", response.Status, response.Code, response.Msg, idErr)
			}
		})
	}
}

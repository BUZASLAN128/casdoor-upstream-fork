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

package object

import "testing"

func TestCerberusSecurityGroupingPoliciesPassEditionCheck(t *testing.T) {
	t.Setenv("license", "")
	for _, ptype := range []string{"g", "g2"} {
		if err := CheckPolicyEdition(ptype); err != nil {
			t.Errorf("CheckPolicyEdition(%q) = %v, want nil", ptype, err)
		}
	}
}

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

package edition

import "testing"

func TestCerberusFeatureEditionWithoutLicense(t *testing.T) {
	t.Setenv("license", "")
	if got := Get(); got != Community {
		t.Fatalf("edition = %q, want %q", got, Community)
	}

	tests := []struct {
		feature string
		edition string
		allowed bool
	}{
		{FeatureExclusiveSignin, Commercial, false},
		{FeatureInactiveTimeout, Commercial, false},
		{FeatureMobileOneClick, Commercial, false},
		{FeatureIdJag, Commercial, false},
		{FeatureMcpGateway, Commercial, false},
		{FeatureKeycloakSyncer, Commercial, false},
		{FeatureMultipleSyncers, Commercial, true},
		{FeatureSecurityPolicy, Commercial, false},
		{FeatureKeyRotation, Commercial, true},
		{FeaturePushMfa, Commercial, false},
		{FeaturePaidIntegrations, Commercial, false},
		{FeatureTracing, Commercial, false},
		{FeatureRbac, Commercial, true},
		{FeatureAbac, Commercial, false},
		{FeatureGuomi, Enterprise, false},
		{FeatureSiemFormats, Enterprise, false},
		{FeatureAdminSeparation, Enterprise, false},
		{FeatureTamperProofLogs, Enterprise, false},
		{FeatureFieldEncryption, Enterprise, false},
		{FeatureSod, Enterprise, false},
		{FeatureConsentLog, Enterprise, false},
		{FeatureGovernance, Enterprise, true},
		{FeatureComplianceReport, Enterprise, true},
		{FeatureSecurityOverview, Enterprise, true},
		{FeatureOtpTokenImport, Enterprise, false},
		{FeaturePluginIdp, Enterprise, false},
		{FeaturePluginIdv, Enterprise, false},
		{FeatureFormFill, Enterprise, false},
		{FeatureHsm, Enterprise, false},
		{FeatureCertLogin, Enterprise, false},
		{FeaturePam, Enterprise, false},
		{FeatureAccessReview, Enterprise, false},
		{FeatureDelegatedAdmin, Enterprise, false},
		{"unclassified feature", Commercial, false},
	}
	for _, tt := range tests {
		t.Run(tt.feature, func(t *testing.T) {
			if got := Allows(tt.edition, tt.feature); got != tt.allowed {
				t.Errorf("Allows(%q, %q) = %t, want %t", tt.edition, tt.feature, got, tt.allowed)
			}

			err := Require(tt.edition, tt.feature)
			if tt.allowed {
				if err != nil {
					t.Errorf("Require(%q, %q) = %v, want nil", tt.edition, tt.feature, err)
				}
				return
			}
			required, ok := err.(*RequiredError)
			if !ok || required.Edition != tt.edition || required.Feature != tt.feature {
				t.Errorf("Require(%q, %q) = %v, want matching RequiredError", tt.edition, tt.feature, err)
			}
		})
	}
}

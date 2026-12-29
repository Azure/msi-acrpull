package authorizer

import (
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	v1beta2 "github.com/Azure/msi-acrpull/api/v1beta2"
)

func TestEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name      string
		input     v1beta2.AzureEnvironmentType
		config    *v1beta2.AirgappedCloudConfiguration
		want      cloud.Configuration
		wantError bool
	}{
		{name: "public", input: v1beta2.AzureEnvironmentPublicCloud, want: cloud.AzurePublic},
		{name: "government", input: v1beta2.AzureEnvironmentUSGovernmentCloud, want: cloud.AzureGovernment},
		{name: "china", input: v1beta2.AzureEnvironmentChinaCloud, want: cloud.AzureChina},
		{name: "missing config", input: v1beta2.AzureEnvironmentAirgappedCloud, wantError: true},
		{name: "unknown", input: "unknown", wantError: true},
		{name: "air-gapped", input: v1beta2.AzureEnvironmentAirgappedCloud, config: &v1beta2.AirgappedCloudConfiguration{EntraAuthorityHost: "https://login.example.com", ResourceManagerAudience: "https://management.example.com"}, want: cloud.Configuration{ActiveDirectoryAuthorityHost: "https://login.example.com", Services: map[cloud.ServiceName]cloud.ServiceConfiguration{cloud.ResourceManager: {Audience: "https://management.example.com"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := environment(tc.input, tc.config)
			if (err != nil) != tc.wantError {
				t.Fatalf("environment() error = %v, wantError %v", err, tc.wantError)
			}
			if got.ActiveDirectoryAuthorityHost != tc.want.ActiveDirectoryAuthorityHost || got.Services[cloud.ResourceManager].Audience != tc.want.Services[cloud.ResourceManager].Audience {
				t.Fatalf("environment() = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestValidateCloudConfig(t *testing.T) {
	for _, tc := range []struct {
		name, host                  string
		allowed                     []string
		managed, missing, wantError bool
	}{
		{name: "missing", missing: true, wantError: true},
		{name: "managed identity", managed: true},
		{name: "no allowlist", host: "https://login.example.com", wantError: true},
		{name: "trusted", host: "https://login.example.com", allowed: []string{"https://login.example.com"}},
		{name: "different host", host: "https://evil.example.com", allowed: []string{"https://login.example.com"}, wantError: true},
		{name: "lookalike", host: "https://login.example.com.evil.com", allowed: []string{"https://login.example.com"}, wantError: true},
		{name: "http", host: "http://login.example.com", allowed: []string{"http://login.example.com"}, wantError: true},
		{name: "userinfo", host: "https://user@login.example.com", allowed: []string{"https://user@login.example.com"}, wantError: true},
		{name: "path", host: "https://login.example.com/path", allowed: []string{"https://login.example.com/path"}, wantError: true},
		{name: "query", host: "https://login.example.com?x=1", allowed: []string{"https://login.example.com?x=1"}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := v1beta2.AcrPullBindingSpec{ACR: v1beta2.AcrConfiguration{Environment: v1beta2.AzureEnvironmentAirgappedCloud}, Auth: v1beta2.AuthenticationMethod{WorkloadIdentity: &v1beta2.WorkloadIdentityAuth{}}}
			if !tc.missing {
				spec.ACR.CloudConfig = &v1beta2.AirgappedCloudConfiguration{EntraAuthorityHost: tc.host}
			}
			if tc.managed {
				spec.Auth = v1beta2.AuthenticationMethod{ManagedIdentity: &v1beta2.ManagedIdentityAuth{}}
			}
			err := ValidateCloudConfig(spec, tc.allowed)
			if (err != nil) != tc.wantError {
				t.Fatalf("ValidateCloudConfig() error = %v, wantError %v", err, tc.wantError)
			}
			if tc.wantError {
				_, err := ARMTokenForBinding(t.Context(), spec, "tenant", "client", "sensitive-token", tc.allowed...)
				if err == nil || strings.Contains(err.Error(), "sensitive-token") {
					t.Fatalf("ARMTokenForBinding() returned unsafe error %v", err)
				}
			}
		})
	}
}
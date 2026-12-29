package authorizer

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	msiacrpullv1beta2 "github.com/Azure/msi-acrpull/api/v1beta2"
)

const (
	defaultARMResource      = "https://management.azure.com/"
	customARMResourceEnvVar = "ARM_RESOURCE"
)

func AcquireARMToken(ctx context.Context, id azidentity.ManagedIDKind) (azcore.AccessToken, error) {
	customARMResource := os.Getenv(customARMResourceEnvVar)
	if customARMResource == "" {
		customARMResource = defaultARMResource
	}

	cred, err := azidentity.NewManagedIdentityCredential(&azidentity.ManagedIdentityCredentialOptions{
		ID:    id,
		Retry: policy.RetryOptions{TryTimeout: tryTimeout},
	})
	if err != nil {
		return azcore.AccessToken{}, fmt.Errorf("failed to build managed identity credential: %w", err)
	}
	return cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{customARMResource}})
}

func ARMTokenForBinding(ctx context.Context, spec msiacrpullv1beta2.AcrPullBindingSpec, tenantId, clientId, serviceAccountToken string, allowedEntraAuthorityHosts ...string) (azcore.AccessToken, error) {
	if err := ValidateCloudConfig(spec, allowedEntraAuthorityHosts); err != nil {
		return azcore.AccessToken{}, err
	}
	env, err := environment(spec.ACR.Environment, spec.ACR.CloudConfig)
	if err != nil {
		return azcore.AccessToken{}, err
	}

	var credential azcore.TokenCredential
	switch {
	case spec.Auth.ManagedIdentity != nil:
		var id azidentity.ManagedIDKind
		if spec.Auth.ManagedIdentity.ClientID != "" {
			id = azidentity.ClientID(spec.Auth.ManagedIdentity.ClientID)
		} else if spec.Auth.ManagedIdentity.ResourceID != "" {
			id = azidentity.ResourceID(spec.Auth.ManagedIdentity.ResourceID)
		}
		credential, err = azidentity.NewManagedIdentityCredential(&azidentity.ManagedIdentityCredentialOptions{
			ID:    id,
			Retry: policy.RetryOptions{TryTimeout: tryTimeout},
		})
	case spec.Auth.WorkloadIdentity != nil:
		// n.b. the built-in azidentity.WorkloadIdentityCredential assumes we're loading a service account token
		// from a file in a Pod, where the Kubernetes API server is rotating it, etc. Unfortunately that is not
		// our use-case here, and we certainly don't want to centralize every service account token we ever mint
		// in the filesystem of this controller, so we can use the lower-level client assertion credential instead.
		credential, err = azidentity.NewClientAssertionCredential(tenantId, clientId, func(ctx context.Context) (string, error) {
			return serviceAccountToken, nil
		}, &azidentity.ClientAssertionCredentialOptions{
			ClientOptions: azcore.ClientOptions{
				Transport: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				}},
				Cloud: cloud.Configuration{ActiveDirectoryAuthorityHost: env.ActiveDirectoryAuthorityHost},
				Retry: policy.RetryOptions{TryTimeout: tryTimeout},
			},
			DisableInstanceDiscovery: true,
		})
	}
	if err != nil {
		return azcore.AccessToken{}, fmt.Errorf("failed to build credential: %w", err)
	}
	if credential == nil {
		// this should never happen with the validation we have on the CRD
		panic(fmt.Errorf("programmer error: ACRPullBinding.Spec.Auth has no method: %#v", spec.Auth))
	}
	return credential.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{env.Services[cloud.ResourceManager].Audience + "/.default"}})
}

// ValidateCloudConfig rejects untrusted authority hosts before any workload token is minted or exchanged.
func ValidateCloudConfig(spec msiacrpullv1beta2.AcrPullBindingSpec, allowedEntraAuthorityHosts []string) error {
	if spec.ACR.Environment != msiacrpullv1beta2.AzureEnvironmentAirgappedCloud {
		return nil
	}
	if spec.ACR.CloudConfig == nil {
		return fmt.Errorf("air-gapped cloud requires cloudConfig")
	}
	if spec.Auth.WorkloadIdentity == nil {
		return nil
	}
	host := spec.ACR.CloudConfig.EntraAuthorityHost
	u, err := url.Parse(host)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !slices.Contains(allowedEntraAuthorityHosts, host) {
		return fmt.Errorf("air-gapped Entra authority host %q is invalid or not allowed", host)
	}
	return nil
}

func environment(input msiacrpullv1beta2.AzureEnvironmentType, config *msiacrpullv1beta2.AirgappedCloudConfiguration) (cloud.Configuration, error) {
	switch input {
	case msiacrpullv1beta2.AzureEnvironmentPublicCloud:
		return cloud.AzurePublic, nil
	case msiacrpullv1beta2.AzureEnvironmentUSGovernmentCloud:
		return cloud.AzureGovernment, nil
	case msiacrpullv1beta2.AzureEnvironmentChinaCloud:
		return cloud.AzureChina, nil
	case msiacrpullv1beta2.AzureEnvironmentAirgappedCloud:
		if config == nil {
			return cloud.Configuration{}, fmt.Errorf("air-gapped cloud requires cloudConfig")
		}
		return cloud.Configuration{
			ActiveDirectoryAuthorityHost: config.EntraAuthorityHost,
			Services: map[cloud.ServiceName]cloud.ServiceConfiguration{
				cloud.ResourceManager: {
					Audience: config.ResourceManagerAudience,
				},
			},
		}, nil
	default:
		return cloud.Configuration{}, fmt.Errorf("unsupported msiacrpullv1beta2.AzureEnvironmentType: %s", input)
	}
}

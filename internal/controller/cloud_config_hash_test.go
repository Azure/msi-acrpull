package controller

import (
	"context"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	v1beta2 "github.com/Azure/msi-acrpull/api/v1beta2"
	"github.com/go-logr/logr/testr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func TestCloudConfigInputsHash(t *testing.T) {
	base := v1beta2.AcrPullBindingSpec{
		ACR: v1beta2.AcrConfiguration{Environment: v1beta2.AzureEnvironmentAirgappedCloud, CloudConfig: &v1beta2.AirgappedCloudConfiguration{EntraAuthorityHost: "https://login.example.com", ResourceManagerAudience: "https://management.example.com"}},
	}
	for _, tc := range []struct {
		name   string
		change func(*v1beta2.AcrPullBindingSpec)
	}{
		{name: "authority", change: func(s *v1beta2.AcrPullBindingSpec) {
			s.ACR.CloudConfig.EntraAuthorityHost = "https://other.example.com"
		}},
		{name: "audience", change: func(s *v1beta2.AcrPullBindingSpec) {
			s.ACR.CloudConfig.ResourceManagerAudience = "https://other.example.com"
		}},
		{name: "removed", change: func(s *v1beta2.AcrPullBindingSpec) { s.ACR.CloudConfig = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := base.DeepCopy()
			tc.change(changed)
			if inputsHash(base) == inputsHash(*changed) {
				t.Fatal("cloud configuration change did not change hash")
			}
		})
	}
	first := base.DeepCopy()
	first.ACR.CloudConfig.EntraAuthorityHost, first.ACR.CloudConfig.ResourceManagerAudience = "a", "bc"
	second := base.DeepCopy()
	second.ACR.CloudConfig.EntraAuthorityHost, second.ACR.CloudConfig.ResourceManagerAudience = "ab", "c"
	if inputsHash(*first) == inputsHash(*second) {
		t.Fatal("distinct cloud configuration fields produced the same hash")
	}
	public := v1beta2.AcrPullBindingSpec{ServiceAccountName: "delegate", ACR: v1beta2.AcrConfiguration{Server: "registry.azurecr.io", Scope: "repository:testing:pull,push", Environment: v1beta2.AzureEnvironmentPublicCloud}, Auth: v1beta2.AuthenticationMethod{ManagedIdentity: &v1beta2.ManagedIdentityAuth{ResourceID: "resource"}}}
	if got := inputsHash(public); got != "2goxvjvcjze0v96ooojjo7okj10q3qo5rtq9tgckauh" {
		t.Fatalf("existing public cloud hash changed: %s", got)
	}
}

func TestCloudConfigChangeRotatesSecret(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	scheme := runtime.NewScheme()
	if err := v1beta2.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"authority", "audience", "unchanged"} {
		t.Run(field, func(t *testing.T) {
			binding := &v1beta2.AcrPullBinding{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "ns", Finalizers: []string{msiAcrPullFinalizerName}},
				Spec: v1beta2.AcrPullBindingSpec{
					ServiceAccountName: "default",
					ACR:                v1beta2.AcrConfiguration{Server: "registry.example.com", Environment: v1beta2.AzureEnvironmentAirgappedCloud, CloudConfig: &v1beta2.AirgappedCloudConfiguration{EntraAuthorityHost: "https://login.example.com", ResourceManagerAudience: "https://management.example.com"}},
					Auth:               v1beta2.AuthenticationMethod{ManagedIdentity: &v1beta2.ManagedIdentityAuth{ClientID: "id"}},
				},
			}
			oldHash := inputsHash(binding.Spec)
			switch field {
			case "authority":
				binding.Spec.ACR.CloudConfig.EntraAuthorityHost = "https://new.example.com"
			case "audience":
				binding.Spec.ACR.CloudConfig.ResourceManagerAudience = "https://new.example.com"
			}
			fetched := false
			logger := testr.New(t)
			r := NewV1beta2Reconciler(&V1beta2ReconcilerOpts{
				CoreOpts:            CoreOpts{Scheme: scheme, Logger: logger, now: func() time.Time { return now }},
				TTLRotationFraction: 0.5,
				fetchArmToken: func(context.Context, v1beta2.AcrPullBindingSpec, string, string, string) (azcore.AccessToken, error) {
					fetched = true
					return azcore.AccessToken{Token: "arm"}, nil
				},
				exchangeArmTokenForAcrToken: func(context.Context, azcore.AccessToken, v1beta2.AcrConfiguration) (azcore.AccessToken, error) {
					return azcore.AccessToken{Token: "acr", ExpiresOn: now.Add(24 * time.Hour)}, nil
				},
			})
			secret := corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: pullSecretName(binding.Name), Namespace: "ns", Annotations: map[string]string{tokenInputsAnnotation: oldHash, tokenRefreshAnnotation: now.Format(time.RFC3339), tokenExpiryAnnotation: now.Add(24 * time.Hour).Format(time.RFC3339)}}}
			sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "ns"}, ImagePullSecrets: []corev1.LocalObjectReference{{Name: secret.Name}}}
			got := r.reconcile(t.Context(), logger, binding, sa, []corev1.Secret{secret}, nil)
			if field == "unchanged" {
				if fetched || got.updateSecret != nil {
					t.Fatal("unchanged configuration unexpectedly rotated secret")
				}
				return
			}
			if !fetched || got.updateSecret == nil || got.updateSecret.Annotations[tokenInputsAnnotation] != inputsHash(binding.Spec) {
				t.Fatalf("changed configuration did not rotate secret: fetched=%v action=%+v", fetched, got)
			}
		})
	}
}
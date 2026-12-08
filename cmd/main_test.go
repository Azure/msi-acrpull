package main

import (
	"flag"
	"reflect"
	"testing"
	"time"
)

func TestValidateReconcileLimits(t *testing.T) {
	for _, testCase := range []struct {
		name              string
		credentialTimeout time.Duration
		reconcileTimeout  time.Duration
		concurrency       int
		wantErr           bool
	}{
		{name: "defaults", credentialTimeout: 30 * time.Second, reconcileTimeout: 2 * time.Minute, concurrency: 5},
		{name: "timeouts disabled", concurrency: 1},
		{name: "credential timeout disabled", reconcileTimeout: 2 * time.Minute, concurrency: 5},
		{name: "reconcile timeout leaves no time to record a credential timeout", credentialTimeout: time.Second, reconcileTimeout: 5 * time.Second, concurrency: 5, wantErr: true},
		{name: "reconcile timeout leaves no time for credential generation", reconcileTimeout: 10 * time.Second, concurrency: 5, wantErr: true},
		{name: "negative timeout", credentialTimeout: -time.Second, concurrency: 5, wantErr: true},
		{name: "no workers", credentialTimeout: 30 * time.Second, reconcileTimeout: 2 * time.Minute, wantErr: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			err := validateReconcileLimits(testCase.credentialTimeout, testCase.reconcileTimeout, testCase.concurrency)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("wantErr = %t, got %v", testCase.wantErr, err)
			}
		})
	}
}

func TestCommaSeparatedValues(t *testing.T) {
	testCases := []struct {
		name  string
		value string
		want  []string
	}{
		{
			name:  "empty value",
			value: "",
		},
		{
			name:  "single value",
			value: "azurecr.io",
			want:  []string{"azurecr.io"},
		},
		{
			name:  "trims and skips empty items",
			value: " azurecr.io, , azurecr.cn ",
			want:  []string{"azurecr.io", "azurecr.cn"},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := commaSeparatedValues(testCase.value)
			if !reflect.DeepEqual(got, testCase.want) {
				t.Fatalf("expected %#v, got %#v", testCase.want, got)
			}
		})
	}
}

func TestCommaSeparatedStringSliceFlag(t *testing.T) {
	var values commaSeparatedStringSlice
	flagSet := flag.NewFlagSet("test", flag.ContinueOnError)
	flagSet.Var(&values, "allowed-acr-server-suffixes", "")

	err := flagSet.Parse([]string{
		"--allowed-acr-server-suffixes=azurecr.io,azurecr.cn",
		"--allowed-acr-server-suffixes=azurecr.de",
	})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	want := []string{"azurecr.io", "azurecr.cn", "azurecr.de"}
	if !reflect.DeepEqual([]string(values), want) {
		t.Fatalf("expected %#v, got %#v", want, []string(values))
	}
}

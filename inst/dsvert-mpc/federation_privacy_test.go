package main

import (
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"testing"
)

func resignPrivacyHello(t *testing.T, f *federation, level string) {
	t.Helper()
	f.self.Body.PrivacyLevel = level
	key, _, err := serviceKey(f.root)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	f.self.Signature = ed25519.Sign(key, append([]byte("dsVert hello v2\x00"), canonical(f.self.Body)...))
}

func TestFederationPrivacyAdmission(t *testing.T) {
	levels := []string{"permissive", "avocado", "banana", "carrot", "non-permissive"}
	for _, local := range levels {
		for _, peer := range levels {
			t.Run(local+"/"+peer, func(t *testing.T) {
				fs, hs, plan, trust := federationFixture(t, 2)
				resignPrivacyHello(t, fs[0], local)
				resignPrivacyHello(t, fs[1], peer)
				hs[0], hs[1] = fs[0].self, fs[1].self
				for _, f := range fs {
					err := f.bind(hs, plan, trust)
					if local == peer {
						if err != nil {
							t.Fatal(err)
						}
					} else {
						if err == nil || !strings.Contains(err.Error(), "datashield.privacyControlLevel") {
							t.Fatalf("expected readable privacy refusal, got %v", err)
						}
						if len(f.context) != 0 || f.peers != nil || f.ready {
							t.Fatal("refused federation became usable")
						}
					}
				}
			})
		}
	}
}

func TestFederationPrivacyMustBeSignedAndKnown(t *testing.T) {
	for _, level := range []string{"", "unknown", "non-permissive"} {
		t.Run("changed/"+level, func(t *testing.T) {
			fs, hs, plan, trust := federationFixture(t, 2)
			hs[1].Body.PrivacyLevel = level
			if err := fs[0].bind(hs, plan, trust); err == nil || !strings.Contains(err.Error(), "identity") {
				t.Fatalf("changed signed level accepted: %v", err)
			}
		})
	}
	for _, level := range []string{"", "unknown"} {
		fs, hs, plan, trust := federationFixture(t, 2)
		resignPrivacyHello(t, fs[1], level)
		hs[1] = fs[1].self
		if err := fs[0].bind(hs, plan, trust); err == nil || !strings.Contains(err.Error(), "invalid or missing signed") {
			t.Fatalf("unknown signed level accepted: %v", err)
		}
		if _, err := newFederation(filepath.Join(t.TempDir(), "service"), "s", "D", "id", level); err == nil {
			t.Fatal("created hello without known privacy level")
		}
	}
}

package main

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestRuntimeCapabilitiesContract(t *testing.T) {
	m := runtimeCapabilities()
	if m.SchemaVersion != 1 || m.RuntimeVersion != runtimeVersion || m.APIVersion != "2.0.0" {
		t.Fatal("incorrect runtime manifest")
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err = json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	var capabilities map[string]json.RawMessage
	if err = json.Unmarshal(got["capabilities"], &capabilities); err != nil {
		t.Fatal(err)
	}
	if len(capabilities) != 2 || capabilities["exact_gc"] == nil || capabilities["typed_source_stream"] == nil {
		t.Fatalf("unexpected capabilities: %v", capabilities)
	}
	want := []string{"exact-gc-derive-master", "exact-gc-capability", "exact-gc-plan-mul", "exact-gc-worker"}
	if !reflect.DeepEqual(m.Capabilities.ExactGC.Commands, want) {
		t.Fatal("unexpected command inventory")
	}
	if !m.Capabilities.ExactGC.Available || !m.Capabilities.TypedSourceStream.Available {
		t.Fatal("missing core capability")
	}
}

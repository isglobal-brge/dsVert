package main

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestRuntimeCapabilitiesContract(t *testing.T) {
	m := runtimeCapabilities()
	if m.SchemaVersion != 1 || m.RuntimeVersion != runtimeVersion || m.APIVersion != "4.13.0" {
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
	if len(capabilities) != 3 || capabilities["alignment"] == nil || capabilities["exact_gc"] == nil || capabilities["typed_source_stream"] == nil {
		t.Fatalf("unexpected capabilities: %v", capabilities)
	}
	want := []string{"service-key", "trust", "federation", "alignment"}
	if !reflect.DeepEqual(m.Capabilities.Alignment.Commands, want) {
		t.Fatal("unexpected command inventory")
	}
	if !m.Capabilities.Alignment.Available || m.Capabilities.ExactGC.Available || m.Capabilities.TypedSourceStream.Available {
		t.Fatal("current or retired capability status is incorrect")
	}
}

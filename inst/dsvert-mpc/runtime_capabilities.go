package main

const (
	runtimeManifestSchemaVersion = 1
	runtimeProtocolVersion       = "dsvert-mpc-runtime-v1"
	runtimePackageVersion        = "1.4.2.9002"
	runtimeAPIVersion            = "2.0.0"
	typedSourceProtocolVersion   = "dsvert-typed-source-stream-v1"
)

var runtimeVersion = runtimePackageVersion

type runtimeFeatureManifest struct {
	Available       bool     `json:"available"`
	CapabilityID    string   `json:"capability_id"`
	ProtocolVersion string   `json:"protocol_version"`
	Commands        []string `json:"commands"`
	Operations      []string `json:"operations"`
	CoreOperations  []string `json:"core_operations,omitempty"`
}
type runtimeFeatureSet struct {
	ExactGC           runtimeFeatureManifest `json:"exact_gc"`
	TypedSourceStream runtimeFeatureManifest `json:"typed_source_stream"`
}
type runtimeCapabilitiesOutput struct {
	SchemaVersion   int               `json:"schema_version"`
	ProtocolVersion string            `json:"protocol_version"`
	RuntimeVersion  string            `json:"runtime_version"`
	APIVersion      string            `json:"api_version"`
	Capabilities    runtimeFeatureSet `json:"capabilities"`
}

func runtimeCapabilities() runtimeCapabilitiesOutput {
	operations := []string{"compare-signed", "truncate-floor", "mul-truncate-checked", "categorical-product-ring128", "count-guard", "clamp-count", "alignment-mask-ring128"}
	return runtimeCapabilitiesOutput{
		SchemaVersion: runtimeManifestSchemaVersion, ProtocolVersion: runtimeProtocolVersion,
		RuntimeVersion: runtimeVersion, APIVersion: runtimeAPIVersion,
		Capabilities: runtimeFeatureSet{
			ExactGC: runtimeFeatureManifest{Available: true, CapabilityID: "exact_gc_v1", ProtocolVersion: exactGCWorkerConfigVersion,
				Commands:   []string{"exact-gc-derive-master", "exact-gc-capability", "exact-gc-plan-mul", "exact-gc-worker"},
				Operations: operations, CoreOperations: operations},
			TypedSourceStream: runtimeFeatureManifest{Available: true, CapabilityID: "typed_source_stream_probe_v1", ProtocolVersion: typedSourceProtocolVersion,
				Commands: []string{"typed-source-stream-probe"}, Operations: []string{"data-free-random-source-probe"}},
		},
	}
}
func handleRuntimeCapabilities() { output(runtimeCapabilities()) }

package main

const (
	runtimeManifestSchemaVersion = 1
	runtimeProtocolVersion       = "dsvert-mpc-runtime-v1"
	runtimePackageVersion        = "1.4.2.9002"
	runtimeAPIVersion            = "4.10.0"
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
	Alignment         runtimeFeatureManifest `json:"alignment"`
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
	return runtimeCapabilitiesOutput{
		SchemaVersion: runtimeManifestSchemaVersion, ProtocolVersion: runtimeProtocolVersion,
		RuntimeVersion: runtimeVersion, APIVersion: runtimeAPIVersion,
		Capabilities: runtimeFeatureSet{
			Alignment: runtimeFeatureManifest{Available: true, CapabilityID: "alignment_v2", ProtocolVersion: "dsvert-alignment-v2",
				Commands: []string{"service-key", "trust", "federation", "alignment"}, Operations: []string{"public-key", "trusted-list", "signed-session", "match", "restore"}},
		},
	}
}
func handleRuntimeCapabilities() { output(runtimeCapabilities()) }

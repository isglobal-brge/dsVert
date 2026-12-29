// psi_ops.go: ECDH-PSI operations using NIST P-256
//
// Implements Private Set Intersection using the commutativity property of
// elliptic curve scalar multiplication: α·(β·H(id)) = β·(α·H(id)).
//
// Identifier hashing uses the pinned RFC 9380 implementation in psi_hash.go.
// Security: DDH assumption on P-256 (semi-honest model); composition review pending.

package main

import (
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"sort"
)

// Application-specific RFC 9380 domain separation for the v4 PSI transcript.
const psiDST = "DSVERT-V04-CS02-with-P256_XMD:SHA-256_SSWU_RO_"
const psiDomainSeparator = "dsVert-PSI-v4"
const psiOPRFH1Domain = "dsVert-PSI-OPRF-H1-v2"
const psiOPRFH2Domain = "dsVert-PSI-OPRF-H2-v2"
const psiOPRFScalarDomain = "dsVert-PSI-OPRF-scalar-v2"

var p256Curve = elliptic.P256()

func psiEncodeComponents(parts ...string) []byte {
	total := 4 * len(parts)
	for _, p := range parts {
		total += len(p)
	}
	out := make([]byte, 0, total)
	var lenBuf [4]byte
	for _, p := range parts {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(p)))
		out = append(out, lenBuf[:]...)
		out = append(out, []byte(p)...)
	}
	return out
}

func deriveOPRFScalar(key, studyID string) (*big.Int, error) {
	if key == "" {
		return nil, fmt.Errorf("pseudonym key required")
	}
	params := p256Curve.Params()
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(psiEncodeComponents(psiOPRFScalarDomain, studyID))
	sum := mac.Sum(nil)
	nMinus1 := new(big.Int).Sub(params.N, big.NewInt(1))
	k := new(big.Int).SetBytes(sum)
	k.Mod(k, nMinus1)
	k.Add(k, big.NewInt(1))
	return k, nil
}

func keyedPseudonymIdentifier(id, key, studyID string) (string, error) {
	k, err := deriveOPRFScalar(key, studyID)
	if err != nil {
		return "", err
	}
	h1Msg := psiEncodeComponents(psiOPRFH1Domain, studyID, id)
	encoded, err := maskP256PointBytes(h1Msg, k.FillBytes(make([]byte, 32)))
	if err != nil {
		return "", err
	}
	qEncoded := base64.StdEncoding.EncodeToString(encoded)

	h := sha256.New()
	h.Write(psiEncodeComponents(psiOPRFH2Domain, studyID, id, qEncoded))
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

func psiIdentifierForMasking(id string, input *PSIMaskInput) (string, error) {
	mode := input.PseudonymMode
	if mode == "" || mode == "none" {
		return id, nil
	}
	if mode != "shared_key" {
		return "", fmt.Errorf("unsupported PSI pseudonym mode %q", mode)
	}
	return keyedPseudonymIdentifier(id, input.PseudonymKey, input.StudyID)
}

// generateScalar generates a random scalar in [1, n-1]
func generateScalar() (*big.Int, error) {
	params := p256Curve.Params()
	nMinus1 := new(big.Int).Sub(params.N, big.NewInt(1))

	k, err := rand.Int(rand.Reader, nMinus1)
	if err != nil {
		return nil, err
	}
	k.Add(k, big.NewInt(1))
	return k, nil
}

// encodePoint compresses an EC point to base64
func encodePoint(x, y *big.Int) string {
	compressed := elliptic.MarshalCompressed(p256Curve, x, y)
	return base64.StdEncoding.EncodeToString(compressed)
}

// decodePoint decompresses a base64 EC point with full validation:
// 1. Valid base64 encoding
// 2. Valid compressed P-256 point format (33 bytes, prefix 0x02 or 0x03)
// 3. Point is on the P-256 curve
// 4. Point is not the point at infinity
// Note: P-256 has cofactor 1, so any on-curve point is in the prime-order subgroup.
func decodePoint(encoded string) (*big.Int, *big.Int, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, nil, fmt.Errorf("base64 decode: %w", err)
	}
	if len(data) != 33 {
		return nil, nil, fmt.Errorf("invalid point length: %d (expected 33)", len(data))
	}
	if data[0] != 0x02 && data[0] != 0x03 {
		return nil, nil, fmt.Errorf("invalid point prefix: 0x%02x", data[0])
	}
	x, y := elliptic.UnmarshalCompressed(p256Curve, data)
	if x == nil {
		return nil, nil, fmt.Errorf("invalid compressed P-256 point")
	}
	if !p256Curve.IsOnCurve(x, y) {
		return nil, nil, fmt.Errorf("point not on P-256 curve")
	}
	if x.Sign() == 0 && y.Sign() == 0 {
		return nil, nil, fmt.Errorf("point at infinity not allowed")
	}
	return x, y, nil
}

// --- JSON I/O types ---

type PSIMaskInput struct {
	IDs           []string `json:"ids"`
	Scalar        string   `json:"scalar"` // empty = generate new
	PseudonymMode string   `json:"pseudonym_mode"`
	PseudonymKey  string   `json:"pseudonym_key"`
	StudyID       string   `json:"study_id"`
}

type PSIMaskOutput struct {
	MaskedPoints []string `json:"masked_points"`
	Scalar       string   `json:"scalar"`
}

type PSIDoubleMaskInput struct {
	Points []string `json:"points"`
	Scalar string   `json:"scalar"`
}

type PSIDoubleMaskOutput struct {
	DoubleMaskedPoints []string `json:"double_masked_points"`
}

type PSIMatchInput struct {
	OwnDoubled []string `json:"own_doubled"`
	RefDoubled []string `json:"ref_doubled"`
	RefIndices []int    `json:"ref_indices"`
}

type PSIMatchOutput struct {
	MatchedOwnRows    []int `json:"matched_own_rows"`
	MatchedRefIndices []int `json:"matched_ref_indices"`
	NMatched          int   `json:"n_matched"`
}

// --- Core operations ---

func psiMask(input *PSIMaskInput) (*PSIMaskOutput, error) {
	var scalar *big.Int
	var err error

	if input.Scalar == "" {
		scalar, err = generateScalar()
		if err != nil {
			return nil, fmt.Errorf("generate scalar: %w", err)
		}
	} else {
		scalarBytes, err := base64.StdEncoding.DecodeString(input.Scalar)
		if err != nil {
			return nil, fmt.Errorf("decode scalar: %w", err)
		}
		scalar = new(big.Int).SetBytes(scalarBytes)
	}

	maskedPoints := make([]string, len(input.IDs))
	for i, id := range input.IDs {
		maskID, err := psiIdentifierForMasking(id, input)
		if err != nil {
			return nil, fmt.Errorf("pseudonymize id %d: %w", i, err)
		}
		encoded, err := maskP256PointBytes([]byte(psiDomainSeparator+maskID), scalar.Bytes())
		if err != nil {
			return nil, err
		}
		maskedPoints[i] = base64.StdEncoding.EncodeToString(encoded)
	}

	return &PSIMaskOutput{
		MaskedPoints: maskedPoints,
		Scalar:       base64.StdEncoding.EncodeToString(scalar.Bytes()),
	}, nil
}

func psiDoubleMask(input *PSIDoubleMaskInput) (*PSIDoubleMaskOutput, error) {
	scalarBytes, err := base64.StdEncoding.DecodeString(input.Scalar)
	if err != nil {
		return nil, fmt.Errorf("decode scalar: %w", err)
	}
	scalar := new(big.Int).SetBytes(scalarBytes)

	doubleMasked := make([]string, len(input.Points))
	for i, pt := range input.Points {
		px, py, err := decodePoint(pt)
		if err != nil {
			return nil, fmt.Errorf("decode point %d: %w", i, err)
		}
		mx, my := p256Curve.ScalarMult(px, py, scalar.Bytes())
		doubleMasked[i] = encodePoint(mx, my)
	}

	return &PSIDoubleMaskOutput{
		DoubleMaskedPoints: doubleMasked,
	}, nil
}

type matchPair struct {
	ownRow int
	refIdx int
}

func psiMatch(input *PSIMatchInput) (*PSIMatchOutput, error) {
	if len(input.RefDoubled) != len(input.RefIndices) {
		return nil, fmt.Errorf("ref_doubled length (%d) != ref_indices length (%d)",
			len(input.RefDoubled), len(input.RefIndices))
	}

	// Build map: ref point → ref index
	refMap := make(map[string]int, len(input.RefDoubled))
	for i, pt := range input.RefDoubled {
		refMap[pt] = input.RefIndices[i]
	}

	// Find matches
	var matches []matchPair
	for ownRow, pt := range input.OwnDoubled {
		if refIdx, found := refMap[pt]; found {
			matches = append(matches, matchPair{ownRow, refIdx})
		}
	}

	// Sort by ref index for deterministic alignment order
	sort.Slice(matches, func(i, j int) bool {
		return matches[i].refIdx < matches[j].refIdx
	})

	// Flatten into output arrays (never nil — always empty slices for JSON)
	matchedOwnRows := make([]int, len(matches))
	matchedRefIndices := make([]int, len(matches))
	for i, m := range matches {
		matchedOwnRows[i] = m.ownRow
		matchedRefIndices[i] = m.refIdx
	}

	return &PSIMatchOutput{
		MatchedOwnRows:    matchedOwnRows,
		MatchedRefIndices: matchedRefIndices,
		NMatched:          len(matches),
	}, nil
}

// ============================================================================
// Binary EC Point Packing (transport optimization)
// ============================================================================

const compressedPointSize = 33 // P-256 compressed point: 1 prefix + 32 x-coordinate

// marshalECPointsBinary packs base64-encoded compressed P-256 points into a binary blob.
// Wire format: count (uint32 LE) || point[0] (33 bytes) || point[1] (33 bytes) || ...
func marshalECPointsBinary(points []string) ([]byte, error) {
	buf := make([]byte, 4+len(points)*compressedPointSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(points)))
	for i, pt := range points {
		raw, err := base64.StdEncoding.DecodeString(pt)
		if err != nil {
			return nil, fmt.Errorf("point %d: base64 decode: %w", i, err)
		}
		if len(raw) != compressedPointSize {
			return nil, fmt.Errorf("point %d: invalid length %d (expected %d)", i, len(raw), compressedPointSize)
		}
		if raw[0] != 0x02 && raw[0] != 0x03 {
			return nil, fmt.Errorf("point %d: invalid prefix 0x%02x", i, raw[0])
		}
		copy(buf[4+i*compressedPointSize:], raw)
	}
	return buf, nil
}

// unmarshalECPointsBinary unpacks a binary blob back to base64-encoded compressed P-256 points.
func unmarshalECPointsBinary(data []byte) ([]string, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("packed data too short: %d bytes", len(data))
	}
	count := int(binary.LittleEndian.Uint32(data[0:4]))
	expected := 4 + count*compressedPointSize
	if len(data) != expected {
		return nil, fmt.Errorf("packed data size mismatch: have %d, expected %d (count=%d)", len(data), expected, count)
	}
	points := make([]string, count)
	for i := 0; i < count; i++ {
		raw := data[4+i*compressedPointSize : 4+(i+1)*compressedPointSize]
		points[i] = base64.StdEncoding.EncodeToString(raw)
	}
	return points, nil
}

// --- PSI Pack/Unpack command I/O types ---

type PSIPackInput struct {
	Points []string `json:"points"` // Base64 compressed P-256 points
}

type PSIPackOutput struct {
	Packed string `json:"packed"` // Base64 binary blob
}

type PSIUnpackInput struct {
	Packed string `json:"packed"` // Base64 binary blob
}

type PSIUnpackOutput struct {
	Points []string `json:"points"` // Base64 compressed P-256 points
}

func handlePSIPackPoints() {
	inputBytes, err := readInputBytes()
	if err != nil {
		outputError(fmt.Sprintf("Failed to read input: %v", err))
		return
	}

	var input PSIPackInput
	if err := unmarshalCommand(inputBytes, &input); err != nil {
		outputError(fmt.Sprintf("Failed to parse input: %v", err))
		return
	}

	packed, err := marshalECPointsBinary(input.Points)
	if err != nil {
		outputError(fmt.Sprintf("PSI pack failed: %v", err))
		return
	}

	outputJSON(PSIPackOutput{
		Packed: base64.StdEncoding.EncodeToString(packed),
	})
}

func handlePSIUnpackPoints() {
	inputBytes, err := readInputBytes()
	if err != nil {
		outputError(fmt.Sprintf("Failed to read input: %v", err))
		return
	}

	var input PSIUnpackInput
	if err := unmarshalCommand(inputBytes, &input); err != nil {
		outputError(fmt.Sprintf("Failed to parse input: %v", err))
		return
	}

	packed, err := base64.StdEncoding.DecodeString(input.Packed)
	if err != nil {
		outputError(fmt.Sprintf("Failed to decode packed data: %v", err))
		return
	}

	points, err := unmarshalECPointsBinary(packed)
	if err != nil {
		outputError(fmt.Sprintf("PSI unpack failed: %v", err))
		return
	}

	outputJSON(PSIUnpackOutput{
		Points: points,
	})
}

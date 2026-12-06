package main

// The local worker channel uses a versioned binary value tree. Numeric vectors
// are contiguous IEEE754 doubles, never decimal JSON. The CLI retains JSON for
// administrator tooling. Lengths are checked before allocating nested values.
import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"
)

var sessionBinaryMagic = []byte{'D', 'S', 'V', 'B', 1}

const sessionBinaryDepth = 64

func binaryCount(r *bytes.Reader, width uint64) (int, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return 0, err
	}
	if uint64(n)*width > uint64(r.Len()) {
		return 0, io.ErrUnexpectedEOF
	}
	return int(n), nil
}
func binaryDecodeValue(r *bytes.Reader, depth int) (interface{}, error) {
	if depth > sessionBinaryDepth {
		return nil, fmt.Errorf("binary nesting limit")
	}
	tag, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	switch tag {
	case 0:
		return nil, nil
	case 1:
		return false, nil
	case 2:
		return true, nil
	case 3:
		var bits uint64
		if err := binary.Read(r, binary.LittleEndian, &bits); err != nil {
			return nil, err
		}
		v := math.Float64frombits(bits)
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("nonfinite binary number")
		}
		return v, nil
	case 4, 5:
		n, err := binaryCount(r, 1)
		if err != nil {
			return nil, err
		}
		v := make([]byte, n)
		if _, err := io.ReadFull(r, v); err != nil {
			return nil, err
		}
		if tag == 5 {
			return base64.StdEncoding.EncodeToString(v), nil
		}
		if !utf8.Valid(v) {
			return nil, fmt.Errorf("invalid binary UTF8")
		}
		return string(v), nil
	case 6, 8:
		width := uint64(1)
		if tag == 8 {
			width = 8
		}
		n, err := binaryCount(r, width)
		if err != nil {
			return nil, err
		}
		values := make([]interface{}, n)
		for i := range values {
			if tag == 8 {
				var bits uint64
				if err = binary.Read(r, binary.LittleEndian, &bits); err != nil {
					return nil, err
				}
				v := math.Float64frombits(bits)
				if math.IsNaN(v) || math.IsInf(v, 0) {
					return nil, fmt.Errorf("nonfinite binary vector")
				}
				values[i] = v
			} else {
				values[i], err = binaryDecodeValue(r, depth+1)
				if err != nil {
					return nil, err
				}
			}
		}
		return values, nil
	case 9:
		n, err := binaryCount(r, 1)
		if err != nil {
			return nil, err
		}
		size, err := binaryCount(r, 1)
		if err != nil {
			return nil, err
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, err
		}
		if bytes.Count(data, []byte{0}) != n || (size > 0 && data[size-1] != 0) || (n == 0 && size != 0) || !utf8.Valid(data) {
			return nil, fmt.Errorf("invalid binary string vector")
		}
		values := make([]interface{}, n)
		for i := range values {
			end := bytes.IndexByte(data, 0)
			if end >= 10000 {
				return nil, fmt.Errorf("binary string vector element limit")
			}
			values[i] = string(data[:end])
			data = data[end+1:]
		}
		return values, nil
	case 7:
		n, err := binaryCount(r, 6)
		if err != nil {
			return nil, err
		}
		values := make(map[string]interface{}, n)
		for i := 0; i < n; i++ {
			key, err := binaryDecodeValue(r, depth+1)
			if err != nil {
				return nil, err
			}
			name, ok := key.(string)
			if !ok || name == "" {
				return nil, fmt.Errorf("invalid binary key")
			}
			if _, ok := values[name]; ok {
				return nil, fmt.Errorf("duplicate binary key")
			}
			value, err := binaryDecodeValue(r, depth+1)
			if err != nil {
				return nil, err
			}
			values[name] = value
		}
		return values, nil
	default:
		return nil, fmt.Errorf("unknown binary value tag")
	}
}
func decodeBinaryFrame(data []byte) (interface{}, error) {
	if len(data) < len(sessionBinaryMagic) || !bytes.Equal(data[:5], sessionBinaryMagic) {
		return nil, fmt.Errorf("unsupported worker frame version")
	}
	r := bytes.NewReader(data[5:])
	v, err := binaryDecodeValue(r, 0)
	if err == nil && r.Len() != 0 {
		err = fmt.Errorf("trailing binary data")
	}
	return v, err
}
func binaryWriteLength(w *bytes.Buffer, n int) error {
	if n < 0 || n > sessionFrameLimit {
		return fmt.Errorf("binary length limit")
	}
	return binary.Write(w, binary.BigEndian, uint32(n))
}
func binaryEncodeValue(w *bytes.Buffer, value reflect.Value, depth int) error {
	if depth > sessionBinaryDepth {
		return fmt.Errorf("binary nesting limit")
	}
	if !value.IsValid() {
		w.WriteByte(0)
		return nil
	}
	for value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer {
		if value.IsNil() {
			w.WriteByte(0)
			return nil
		}
		value = value.Elem()
	}
	if value.Type() == reflect.TypeOf(json.Number("")) {
		n, err := value.Interface().(json.Number).Float64()
		if err != nil {
			return err
		}
		return binaryEncodeValue(w, reflect.ValueOf(n), depth)
	}
	switch value.Kind() {
	case reflect.Bool:
		if value.Bool() {
			w.WriteByte(2)
		} else {
			w.WriteByte(1)
		}
	case reflect.String:
		s := value.String()
		// Reversible compression of canonical base64 fields. The tag preserves
		// their string type for existing arithmetic handlers and R callers.
		if len(s) >= 64 {
			if raw, err := base64.StdEncoding.Strict().DecodeString(s); err == nil && base64.StdEncoding.EncodeToString(raw) == s {
				w.WriteByte(5)
				if err := binaryWriteLength(w, len(raw)); err != nil {
					return err
				}
				w.Write(raw)
				return nil
			}
		}
		if !utf8.ValidString(s) {
			return fmt.Errorf("invalid binary UTF8")
		}
		w.WriteByte(4)
		if err := binaryWriteLength(w, len(s)); err != nil {
			return err
		}
		w.WriteString(s)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n := value.Int()
		if n < -(1<<53) || n > 1<<53 {
			return fmt.Errorf("binary integer precision")
		}
		w.WriteByte(3)
		binary.Write(w, binary.LittleEndian, math.Float64bits(float64(n)))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n := value.Uint()
		if n > 1<<53 {
			return fmt.Errorf("binary integer precision")
		}
		w.WriteByte(3)
		binary.Write(w, binary.LittleEndian, math.Float64bits(float64(n)))
	case reflect.Float32, reflect.Float64:
		n := value.Float()
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return fmt.Errorf("nonfinite binary number")
		}
		w.WriteByte(3)
		binary.Write(w, binary.LittleEndian, math.Float64bits(n))
	case reflect.Slice, reflect.Array:
		if value.Kind() == reflect.Slice && value.IsNil() {
			w.WriteByte(0)
			return nil
		}
		if value.Type().Elem().Kind() == reflect.Uint8 {
			w.WriteByte(5)
			if err := binaryWriteLength(w, value.Len()); err != nil {
				return err
			}
			if value.Kind() == reflect.Slice {
				w.Write(value.Bytes())
			} else {
				for i := 0; i < value.Len(); i++ {
					w.WriteByte(byte(value.Index(i).Uint()))
				}
			}
			return nil
		}
		// PSI emits large string lists. Pack their UTF8 bytes with NUL
		// terminators so R can read/write the entire vector in native code.
		stringsOnly := value.Type().Elem().Kind() == reflect.String || value.Len() > 0
		var packed bytes.Buffer
		for i := 0; stringsOnly && i < value.Len(); i++ {
			item := value.Index(i)
			if item.Kind() == reflect.Interface && !item.IsNil() {
				item = item.Elem()
			}
			if item.Kind() != reflect.String {
				stringsOnly = false
				break
			}
			s := item.String()
			if !utf8.ValidString(s) {
				return fmt.Errorf("invalid binary UTF8")
			}
			if len(s) >= 10000 || strings.IndexByte(s, 0) >= 0 {
				stringsOnly = false
				break
			}
			if len(s)+1 > sessionFrameLimit-packed.Len() {
				return fmt.Errorf("binary string vector limit")
			}
			packed.WriteString(s)
			packed.WriteByte(0)
		}
		if stringsOnly {
			w.WriteByte(9)
			if err := binaryWriteLength(w, value.Len()); err != nil {
				return err
			}
			if err := binaryWriteLength(w, packed.Len()); err != nil {
				return err
			}
			w.Write(packed.Bytes())
			return nil
		}
		w.WriteByte(6)
		if err := binaryWriteLength(w, value.Len()); err != nil {
			return err
		}
		for i := 0; i < value.Len(); i++ {
			if err := binaryEncodeValue(w, value.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		if value.IsNil() {
			w.WriteByte(0)
			return nil
		}
		if value.Type().Key().Kind() != reflect.String {
			return fmt.Errorf("binary map key type")
		}
		keys := value.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		w.WriteByte(7)
		if err := binaryWriteLength(w, len(keys)); err != nil {
			return err
		}
		for _, key := range keys {
			if err := binaryEncodeValue(w, key, depth+1); err != nil {
				return err
			}
			if err := binaryEncodeValue(w, value.MapIndex(key), depth+1); err != nil {
				return err
			}
		}
	case reflect.Struct:
		type field struct {
			name  string
			value reflect.Value
		}
		fields := []field{}
		for i := 0; i < value.NumField(); i++ {
			f := value.Type().Field(i)
			if f.PkgPath != "" {
				continue
			}
			parts := strings.Split(f.Tag.Get("json"), ",")
			name := parts[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			v := value.Field(i)
			omit := false
			for _, flag := range parts[1:] {
				if flag == "omitempty" {
					omit = v.IsZero() || ((v.Kind() == reflect.Slice || v.Kind() == reflect.Map || v.Kind() == reflect.String) && v.Len() == 0)
				}
			}
			if !omit {
				fields = append(fields, field{name, v})
			}
		}
		w.WriteByte(7)
		if err := binaryWriteLength(w, len(fields)); err != nil {
			return err
		}
		for _, f := range fields {
			if err := binaryEncodeValue(w, reflect.ValueOf(f.name), depth+1); err != nil {
				return err
			}
			if err := binaryEncodeValue(w, f.value, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unsupported binary type")
	}
	if w.Len() > sessionFrameLimit {
		return fmt.Errorf("binary frame limit")
	}
	return nil
}
func encodeBinaryFrame(value interface{}) ([]byte, error) {
	var w bytes.Buffer
	w.Write(sessionBinaryMagic)
	if err := binaryEncodeValue(&w, reflect.ValueOf(value), 0); err != nil {
		clear(w.Bytes())
		return nil, err
	}
	return w.Bytes(), nil
}

// Bind decoded binary values directly to the existing command structs. This
// avoids a JSON round trip inside Go, including for large numeric input arrays.
func assignBinaryValue(dst reflect.Value, src interface{}) error {
	if src == nil {
		dst.SetZero()
		return nil
	}
	if dst.Kind() == reflect.Pointer {
		if dst.IsNil() {
			dst.Set(reflect.New(dst.Type().Elem()))
		}
		return assignBinaryValue(dst.Elem(), src)
	}
	switch dst.Kind() {
	case reflect.Interface:
		dst.Set(reflect.ValueOf(src))
		return nil
	case reflect.String:
		if v, ok := src.(string); ok {
			dst.SetString(v)
			return nil
		}
	case reflect.Bool:
		if v, ok := src.(bool); ok {
			dst.SetBool(v)
			return nil
		}
	case reflect.Float32, reflect.Float64:
		if v, ok := src.(float64); ok && !dst.OverflowFloat(v) {
			dst.SetFloat(v)
			return nil
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if v, ok := src.(float64); ok && v >= -(1<<53) && v <= 1<<53 && math.Trunc(v) == v && !dst.OverflowInt(int64(v)) {
			dst.SetInt(int64(v))
			return nil
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if v, ok := src.(float64); ok && v >= 0 && v <= 1<<53 && math.Trunc(v) == v && !dst.OverflowUint(uint64(v)) {
			dst.SetUint(uint64(v))
			return nil
		}
	case reflect.Slice:
		if dst.Type().Elem().Kind() == reflect.Uint8 {
			if v, ok := src.(string); ok {
				raw, err := base64.StdEncoding.Strict().DecodeString(v)
				if err != nil {
					return err
				}
				dst.SetBytes(raw)
				return nil
			}
		}
		if values, ok := src.([]interface{}); ok {
			dst.Set(reflect.MakeSlice(dst.Type(), len(values), len(values)))
			for i, v := range values {
				if err := assignBinaryValue(dst.Index(i), v); err != nil {
					return err
				}
			}
			return nil
		}
	case reflect.Struct:
		if values, ok := src.(map[string]interface{}); ok {
			for i := 0; i < dst.NumField(); i++ {
				f := dst.Type().Field(i)
				if f.PkgPath != "" {
					continue
				}
				name := strings.Split(f.Tag.Get("json"), ",")[0]
				if name == "-" {
					continue
				}
				if name == "" {
					name = f.Name
				}
				if v, exists := values[name]; exists {
					if err := assignBinaryValue(dst.Field(i), v); err != nil {
						return fmt.Errorf("binary field %s: %w", name, err)
					}
				}
			}
			return nil
		}
	case reflect.Map:
		if values, ok := src.(map[string]interface{}); ok && dst.Type().Key().Kind() == reflect.String {
			dst.Set(reflect.MakeMapWithSize(dst.Type(), len(values)))
			for k, v := range values {
				item := reflect.New(dst.Type().Elem()).Elem()
				if err := assignBinaryValue(item, v); err != nil {
					return err
				}
				dst.SetMapIndex(reflect.ValueOf(k).Convert(dst.Type().Key()), item)
			}
			return nil
		}
	}
	return fmt.Errorf("binary value type mismatch")
}
func unmarshalCommand(data []byte, dst interface{}) error {
	if commandBinaryOutput {
		target := reflect.ValueOf(dst)
		if target.Kind() != reflect.Pointer || target.IsNil() {
			return fmt.Errorf("invalid binary target")
		}
		return assignBinaryValue(target.Elem(), commandBinaryInput)
	}
	if !bytes.HasPrefix(data, []byte("DSVB")) {
		return json.Unmarshal(data, dst)
	}
	v, err := decodeBinaryFrame(data)
	if err != nil {
		return err
	}
	target := reflect.ValueOf(dst)
	if target.Kind() != reflect.Pointer || target.IsNil() {
		return fmt.Errorf("invalid binary target")
	}
	return assignBinaryValue(target.Elem(), v)
}

var commandBinaryOutput bool
var commandBinaryInput interface{}

func writeCommandOutput(v interface{}) {
	if !commandBinaryOutput {
		j, err := json.Marshal(v)
		if err != nil {
			mpcFatalError("marshal output failed")
		}
		fmt.Fprintln(commandOutput, string(j))
		return
	}
	frame, err := encodeBinaryFrame(v)
	if err != nil {
		mpcFatalError("binary output failed")
	}
	defer clear(frame)
	if _, err = commandOutput.Write(frame); err != nil {
		mpcFatalError("binary output failed")
	}
}

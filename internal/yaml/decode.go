// OZ-001 — Unmarshal sonucunu reflect ile struct'lara dolduran Decode.
package yaml

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
)

var durationType = reflect.TypeOf(time.Duration(0))

// Decode, YAML'ı ayrıştırıp out'a (işaretçi) doldurur. Struct etiketi: `yaml:"ad,omitempty"`,
// `yaml:"-"` alanı atlar, `yaml:",inline"` gömülü struct'ı düzleştirir. Bilinmeyen anahtarlar yok sayılır.
// Tekil değer []T alanına tek elemanlı liste olarak kabul edilir (ör. `tags: a` -> []string{"a"}).
func Decode(data []byte, out any) error {
	v, err := Unmarshal(data)
	if err != nil {
		return err
	}
	return DecodeInto(v, out)
}

// DecodeInto, Unmarshal'dan gelen hazır bir değeri (alt ağaç dahil) out'a doldurur.
func DecodeInto(v any, out any) error {
	rv := reflect.ValueOf(out)
	if rv.Kind() != reflect.Ptr || rv.IsNil() {
		return errors.New("yaml: Decode target must be a non-nil pointer")
	}
	return assign(rv.Elem(), v, "")
}

type fieldInfo struct {
	name  string
	index []int
}

func structFields(t reflect.Type, prefix []int) []fieldInfo {
	var out []fieldInfo
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("yaml")
		if tag == "-" {
			continue
		}
		parts := strings.Split(tag, ",")
		name := parts[0]
		inline := false
		for _, o := range parts[1:] {
			if o == "inline" {
				inline = true
			}
		}
		idx := append(append([]int{}, prefix...), i)
		if f.Anonymous && f.Type.Kind() == reflect.Struct && (inline || name == "") {
			out = append(out, structFields(f.Type, idx)...)
			continue
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		out = append(out, fieldInfo{name: name, index: idx})
	}
	return out
}

func typeName(v any) string {
	switch v.(type) {
	case map[string]any:
		return "mapping"
	case []any:
		return "sequence"
	case string:
		return "string"
	case int:
		return "int"
	case float64:
		return "float"
	case bool:
		return "bool"
	}
	return fmt.Sprintf("%T", v)
}

func decErr(src any, dst reflect.Type, path string) error {
	if path == "" {
		path = "(root)"
	}
	return fmt.Errorf("yaml: cannot decode %s into %s at %s", typeName(src), dst, path)
}

func assign(dst reflect.Value, src any, path string) error {
	if src == nil {
		return nil
	}
	switch dst.Kind() {
	case reflect.Ptr:
		if dst.IsNil() {
			dst.Set(reflect.New(dst.Type().Elem()))
		}
		return assign(dst.Elem(), src, path)
	case reflect.Interface:
		if dst.NumMethod() != 0 {
			return decErr(src, dst.Type(), path)
		}
		dst.Set(reflect.ValueOf(src))
		return nil
	case reflect.String:
		switch s := src.(type) {
		case string:
			dst.SetString(s)
		case int:
			dst.SetString(strconv.Itoa(s))
		case float64:
			dst.SetString(strconv.FormatFloat(s, 'g', -1, 64))
		case bool:
			dst.SetString(strconv.FormatBool(s))
		default:
			return decErr(src, dst.Type(), path)
		}
		return nil
	case reflect.Bool:
		if b, ok := src.(bool); ok {
			dst.SetBool(b)
			return nil
		}
		return decErr(src, dst.Type(), path)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if dst.Type() == durationType {
			if s, ok := src.(string); ok {
				d, err := time.ParseDuration(s)
				if err != nil {
					return fmt.Errorf("yaml: invalid duration %q at %s", s, path)
				}
				dst.SetInt(int64(d))
				return nil
			}
		}
		var n int64
		switch x := src.(type) {
		case int:
			n = int64(x)
		case float64:
			if x != float64(int64(x)) {
				return decErr(src, dst.Type(), path)
			}
			n = int64(x)
		default:
			return decErr(src, dst.Type(), path)
		}
		if dst.OverflowInt(n) {
			return fmt.Errorf("yaml: value %d overflows %s at %s", n, dst.Type(), path)
		}
		dst.SetInt(n)
		return nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		x, ok := src.(int)
		if !ok || x < 0 || dst.OverflowUint(uint64(x)) {
			return decErr(src, dst.Type(), path)
		}
		dst.SetUint(uint64(x))
		return nil
	case reflect.Float32, reflect.Float64:
		switch x := src.(type) {
		case int:
			dst.SetFloat(float64(x))
		case float64:
			dst.SetFloat(x)
		default:
			return decErr(src, dst.Type(), path)
		}
		return nil
	case reflect.Slice:
		list, ok := src.([]any)
		if !ok {
			list = []any{src} // tekil değer -> tek elemanlı liste
		}
		out := reflect.MakeSlice(dst.Type(), len(list), len(list))
		for i, e := range list {
			if err := assign(out.Index(i), e, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		dst.Set(out)
		return nil
	case reflect.Map:
		m, ok := src.(map[string]any)
		if !ok || dst.Type().Key().Kind() != reflect.String {
			return decErr(src, dst.Type(), path)
		}
		out := reflect.MakeMapWithSize(dst.Type(), len(m))
		for k, e := range m {
			ev := reflect.New(dst.Type().Elem()).Elem()
			if err := assign(ev, e, joinPath(path, k)); err != nil {
				return err
			}
			out.SetMapIndex(reflect.ValueOf(k).Convert(dst.Type().Key()), ev)
		}
		dst.Set(out)
		return nil
	case reflect.Struct:
		m, ok := src.(map[string]any)
		if !ok {
			return decErr(src, dst.Type(), path)
		}
		for _, f := range structFields(dst.Type(), nil) {
			e, found := m[f.name]
			if !found {
				continue
			}
			if err := assign(dst.FieldByIndex(f.index), e, joinPath(path, f.name)); err != nil {
				return err
			}
		}
		return nil
	}
	return decErr(src, dst.Type(), path)
}

func joinPath(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

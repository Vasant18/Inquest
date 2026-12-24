package query

import (
	"reflect"
	"strings"

	"github.com/Vasant18/inquest/event"
)

// sweep returns a copy of v in which every string, in every field, slice
// element and map key or value, has been through clean. It is the one boundary
// every answer passes, so a field added to a view later cannot reach a reader
// uncleaned. Slices and maps are copied, never changed in place, because they
// may be the engine's own data and queries run together. A field tagged
// `query:"raw"` is a citation of a source line and may be longer.
func sweep[T any](v T) T {
	scrub(reflect.ValueOf(&v).Elem(), MaxField)
	return v
}

func scrub(v reflect.Value, limit int) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(clean(v.String(), limit))
		}
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.CanSet() {
				lim := limit
				if t.Field(i).Tag.Get("query") == "raw" {
					lim = MaxRaw
				}
				scrub(f, lim)
			}
		}
	case reflect.Slice:
		if v.IsNil() {
			return
		}
		c := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(c, v)
		for i := 0; i < c.Len(); i++ {
			scrub(c.Index(i), limit)
		}
		v.Set(c)
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			scrub(v.Index(i), limit)
		}
	case reflect.Map:
		if v.IsNil() {
			return
		}
		m := reflect.MakeMapWithSize(v.Type(), v.Len())
		for it := v.MapRange(); it.Next(); {
			k := reflect.New(v.Type().Key()).Elem()
			k.Set(it.Key())
			scrub(k, limit)
			val := reflect.New(v.Type().Elem()).Elem()
			val.Set(it.Value())
			scrub(val, limit)
			m.SetMapIndex(k, val)
		}
		v.Set(m)
	case reflect.Pointer:
		if !v.IsNil() {
			c := reflect.New(v.Type().Elem())
			c.Elem().Set(v.Elem())
			scrub(c.Elem(), limit)
			v.Set(c)
		}
	}
}

// finish makes a rendered answer safe to print and bounds it: every line is
// made visible, so only newlines remain as controls.
func finish(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = event.Visible(l)
	}
	return Cap(strings.Join(lines, "\n"), MaxText)
}

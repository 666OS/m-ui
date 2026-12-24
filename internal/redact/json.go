package redact

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

const placeholderJSON = `"[REDACTED]"`

func isSensitiveKeyBytes(k []byte) bool {
	if len(k) == 0 || len(k) > 24 {
		return false
	}
	var buf [24]byte
	for i, c := range k {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	_, ok := sensitiveKeys[string(buf[:len(k)])]
	return ok
}

func isConfigJSONKeyBytes(k []byte) bool {
	return len(k) == len("config_json") && strings.EqualFold(string(k), "config_json")
}

func isSubURLKeyBytes(k []byte) bool {
	return len(k) == len("sub_url") && strings.EqualFold(string(k), "sub_url")
}

func JSONBytes(src []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(src))
	if !writeRedactedValue(&out, src, 0) {
		var generic any
		if err := json.Unmarshal(src, &generic); err != nil {
			return src
		}
		b, err := json.Marshal(Value(generic))
		if err != nil {
			return src
		}
		return b
	}
	return out.Bytes()
}

func RedactJSONInto(dst *bytes.Buffer, src []byte) {
	start := dst.Len()
	dst.Grow(len(src))
	if !writeRedactedValue(dst, src, 0) {
		dst.Truncate(start)
		var generic any
		if err := json.Unmarshal(src, &generic); err == nil {
			if b, err := json.Marshal(Value(generic)); err == nil {
				_, _ = dst.Write(b)
				return
			}
		}
		_, _ = dst.Write(src)
	}
}

func skipWS(s []byte, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func scanJSONStringEnd(s []byte, start int) (int, bool, bool) {
	if start >= len(s) || s[start] != '"' {
		return start, false, false
	}
	escaped := false
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			escaped = true
			i++
			continue
		}
		if c == '"' {
			return i + 1, escaped, true
		}
	}
	return len(s), escaped, false
}

func scanJSONValueEnd(s []byte, start int) (int, bool) {
	i := skipWS(s, start)
	if i >= len(s) {
		return i, false
	}
	switch s[i] {
	case '"':
		end, _, ok := scanJSONStringEnd(s, i)
		return end, ok
	case '{', '[':
		depth := 1
		i++
		for i < len(s) && depth > 0 {
			switch s[i] {
			case '"':
				end, _, ok := scanJSONStringEnd(s, i)
				if !ok {
					return len(s), false
				}
				i = end
			case '{', '[':
				depth++
				i++
			case '}', ']':
				depth--
				i++
			default:
				i++
			}
		}
		return i, depth == 0
	default:
		for i < len(s) {
			switch s[i] {
			case ',', '}', ']', ' ', '\t', '\r', '\n':
				return i, true
			default:
				i++
			}
		}
		return i, true
	}
}

func writeJSONStringEscaped(dst *bytes.Buffer, s string) {
	b, err := json.Marshal(s)
	if err != nil {
		dst.WriteString(strconv.Quote(s))
		return
	}
	dst.Write(b)
}

func writeSensitiveValue(dst *bytes.Buffer, src []byte, start int, isSubURL bool) (int, bool) {
	i := skipWS(src, start)
	if i >= len(src) {
		return i, false
	}
	switch src[i] {
	case 'n':
		if i+4 <= len(src) && string(src[i:i+4]) == "null" {
			dst.WriteString("null")
			return i + 4, true
		}
		return i, false
	case '"':
		end, escaped, ok := scanJSONStringEnd(src, i)
		if !ok {
			return end, false
		}
		if end == i+2 {
			dst.WriteString(`""`)
			return end, true
		}
		if isSubURL {
			var s string
			if !escaped {
				s = string(src[i+1 : end-1])
			} else if err := json.Unmarshal(src[i:end], &s); err != nil {
				return end, false
			}
			writeJSONStringEscaped(dst, SubURL(s))
			return end, true
		}
		dst.WriteString(placeholderJSON)
		return end, true
	case '[':
		j := skipWS(src, i+1)
		dst.WriteByte('[')
		if j < len(src) && src[j] == ']' {
			dst.WriteByte(']')
			return j + 1, true
		}
		first := true
		for j < len(src) {
			end, ok := scanJSONValueEnd(src, j)
			if !ok {
				return end, false
			}
			if !first {
				dst.WriteByte(',')
			}
			first = false
			dst.WriteString(placeholderJSON)
			j = skipWS(src, end)
			if j >= len(src) {
				return j, false
			}
			if src[j] == ']' {
				dst.WriteByte(']')
				return j + 1, true
			}
			if src[j] != ',' {
				return j, false
			}
			j = skipWS(src, j+1)
		}
		return j, false
	default:
		end, ok := scanJSONValueEnd(src, i)
		if !ok {
			return end, false
		}
		dst.WriteString(placeholderJSON)
		return end, true
	}
}

func writeRedactedValue(dst *bytes.Buffer, src []byte, start int) bool {
	end, ok := writeRedactedValueAt(dst, src, start)
	if !ok {
		return false
	}
	return skipWS(src, end) == len(src)
}

func writeRedactedValueAt(dst *bytes.Buffer, src []byte, start int) (int, bool) {
	i := skipWS(src, start)
	if i >= len(src) {
		return i, false
	}
	switch src[i] {
	case '{':
		dst.WriteByte('{')
		j := skipWS(src, i+1)
		if j < len(src) && src[j] == '}' {
			dst.WriteByte('}')
			return j + 1, true
		}
		first := true
		for j < len(src) {
			kEnd, kEscaped, ok := scanJSONStringEnd(src, j)
			if !ok {
				return kEnd, false
			}
			var keyBytes []byte
			if !kEscaped {
				keyBytes = src[j+1 : kEnd-1]
			} else {
				var ks string
				if err := json.Unmarshal(src[j:kEnd], &ks); err != nil {
					return kEnd, false
				}
				keyBytes = []byte(ks)
			}
			colon := skipWS(src, kEnd)
			if colon >= len(src) || src[colon] != ':' {
				return colon, false
			}
			if !first {
				dst.WriteByte(',')
			}
			first = false
			dst.Write(src[j:kEnd])
			dst.WriteByte(':')

			valStart := skipWS(src, colon+1)
			var valEnd int
			if isSensitiveKeyBytes(keyBytes) {
				valEnd, ok = writeSensitiveValue(dst, src, valStart, isSubURLKeyBytes(keyBytes))
			} else if isConfigJSONKeyBytes(keyBytes) && valStart < len(src) && src[valStart] == '"' {
				valEnd, ok = writeRedactedConfigJSON(dst, src, valStart)
			} else {
				valEnd, ok = writeRedactedValueAt(dst, src, valStart)
			}
			if !ok {
				return valEnd, false
			}
			j = skipWS(src, valEnd)
			if j >= len(src) {
				return j, false
			}
			if src[j] == '}' {
				dst.WriteByte('}')
				return j + 1, true
			}
			if src[j] != ',' {
				return j, false
			}
			j = skipWS(src, j+1)
		}
		return j, false
	case '[':
		dst.WriteByte('[')
		j := skipWS(src, i+1)
		if j < len(src) && src[j] == ']' {
			dst.WriteByte(']')
			return j + 1, true
		}
		first := true
		for j < len(src) {
			if !first {
				dst.WriteByte(',')
			}
			first = false
			valEnd, ok := writeRedactedValueAt(dst, src, j)
			if !ok {
				return valEnd, false
			}
			j = skipWS(src, valEnd)
			if j >= len(src) {
				return j, false
			}
			if src[j] == ']' {
				dst.WriteByte(']')
				return j + 1, true
			}
			if src[j] != ',' {
				return j, false
			}
			j = skipWS(src, j+1)
		}
		return j, false
	case '"':
		end, escaped, ok := scanJSONStringEnd(src, i)
		if !ok {
			return end, false
		}
		raw := src[i+1 : end-1]
		hasUnicodeEscape := escaped && (bytes.Contains(raw, []byte(`\u`)) || bytes.Contains(raw, []byte(`\U`)))
		if !hasUnicodeEscape && !bytes.Contains(raw, []byte("/sub/")) && !bytes.Contains(raw, []byte(`\/sub\/`)) {
			dst.Write(src[i:end])
			return end, true
		}
		var s string
		if !escaped {
			s = string(raw)
		} else if err := json.Unmarshal(src[i:end], &s); err != nil {
			return end, false
		}
		writeJSONStringEscaped(dst, SubURL(s))
		return end, true
	default:
		end, ok := scanJSONValueEnd(src, i)
		if !ok {
			return end, false
		}
		dst.Write(src[i:end])
		return end, true
	}
}

func writeRedactedConfigJSON(dst *bytes.Buffer, src []byte, start int) (int, bool) {
	end, _, ok := scanJSONStringEnd(src, start)
	if !ok {
		return end, false
	}
	if end == start+2 {
		dst.WriteString(`""`)
		return end, true
	}
	var inner string
	if err := json.Unmarshal(src[start:end], &inner); err != nil {
		return end, false
	}
	if strings.TrimSpace(inner) == "" {
		dst.Write(src[start:end])
		return end, true
	}
	innerBytes := []byte(inner)
	var red bytes.Buffer
	if !writeRedactedValue(&red, innerBytes, 0) {
		dst.Write(src[start:end])
		return end, true
	}
	writeJSONStringEscaped(dst, red.String())
	return end, true
}

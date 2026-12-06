package security

import (
	"html"
	"net/url"
	"strconv"
	"strings"
)

// NormalizeAttackInput implements OWASP CRS / Coraza / SafeLine multi-layer anti-evasion decoding:
//  1. Up to 3 passes of iterative URL percent/query unescaping (%252e%252e%252f -> ../)
//  2. HTML entity unescaping (&#x3c;script&#x3e; -> <script>)
//  3. Unicode & hex escape decoding (\u002e, \x2e -> .)
//  4. MySQL versioned comments & inline SQL comment unwrapping (UN/**/ION /*!50000SELECT*/ -> union select)
//  5. Path traversal canonicalization (/./ -> /, // -> /, null byte removal)
func NormalizeAttackInput(raw string) string {
	if raw == "" {
		return ""
	}
	s := raw

	// 1. Multi-pass URL decoding (catches double/triple encoding evasion)
	for pass := 0; pass < 3; pass++ {
		if !strings.Contains(s, "%") && !strings.Contains(s, "+") {
			break
		}
		dec, err := url.QueryUnescape(s)
		if err != nil {
			dec, err = url.PathUnescape(s)
			if err != nil {
				dec = unescapeLenientPercent(s)
			}
		}
		if dec == s {
			break
		}
		s = dec
	}

	// 2. HTML entity decoding
	if strings.Contains(s, "&") {
		s = html.UnescapeString(s)
	}

	// 3. Unicode (\uXXXX) and Hex (\xXX) escape normalization
	if strings.Contains(s, `\u`) || strings.Contains(s, `\x`) || strings.Contains(s, `\U`) {
		s = decodeSlashEscapes(s)
	}

	// 4. Strip null bytes & control chars
	s = strings.ReplaceAll(s, "\x00", "")

	// 5. Unwrap MySQL versioned comments /*!50000SELECT*/ -> SELECT, and strip inline /*...*/ comments
	if strings.Contains(s, "/*") {
		s = stripAndUnwrapSQLComments(s)
	}

	// 6. Collapse repeated path slashes & /./ segments and collapse multi-whitespace
	for strings.Contains(s, "/./") {
		s = strings.ReplaceAll(s, "/./", "/")
	}
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	s = collapseSpaces(strings.ToLower(s))
	return s
}

func unescapeLenientPercent(in string) string {
	var b strings.Builder
	b.Grow(len(in))
	for i := 0; i < len(in); i++ {
		if in[i] == '%' && i+2 < len(in) {
			if v, err := strconv.ParseUint(in[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		} else if in[i] == '+' {
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(in[i])
	}
	return b.String()
}

func decodeSlashEscapes(in string) string {
	var b strings.Builder
	b.Grow(len(in))
	for i := 0; i < len(in); i++ {
		if in[i] == '\\' && i+3 < len(in) && (in[i+1] == 'x' || in[i+1] == 'X') {
			if v, err := strconv.ParseUint(in[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		if in[i] == '\\' && i+5 < len(in) && (in[i+1] == 'u' || in[i+1] == 'U') {
			if v, err := strconv.ParseUint(in[i+2:i+6], 16, 16); err == nil {
				b.WriteRune(rune(v))
				i += 5
				continue
			}
		}
		b.WriteByte(in[i])
	}
	return b.String()
}

func stripAndUnwrapSQLComments(in string) string {
	var b strings.Builder
	b.Grow(len(in))
	i := 0
	for i < len(in) {
		if i+1 < len(in) && in[i] == '/' && in[i+1] == '*' {
			end := strings.Index(in[i+2:], "*/")
			if end < 0 {
				break
			}
			inner := in[i+2 : i+2+end]
			// MySQL versioned execution comment /*!50000UNION*/ -> keep inner SQL payload with space!
			if strings.HasPrefix(inner, "!") {
				j := 1
				for j < len(inner) && inner[j] >= '0' && inner[j] <= '9' {
					j++
				}
				b.WriteByte(' ')
				b.WriteString(inner[j:])
				b.WriteByte(' ')
			}
			// Pure inline obfuscation comment UN/**/ION -> stripped cleanly so UN + ION merges to UNION!
			i = i + 2 + end + 2
			continue
		}
		b.WriteByte(in[i])
		i++
	}
	return b.String()
}

func collapseSpaces(in string) string {
	var b strings.Builder
	b.Grow(len(in))
	prevSpace := false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		prevSpace = false
		b.WriteByte(c)
	}
	return b.String()
}

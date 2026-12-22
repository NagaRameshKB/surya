package mcpgw

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"

	"github.com/NagaRameshKB/surya/internal/registry/tools"
)

var errHeaderValue = errors.New("mcpgw: argument cannot be sent as a header")

// maxSafeInteger is the largest integer the MCP specification lets a header carry (2^53-1).
const maxSafeInteger = 1<<53 - 1

// paramHeaders builds the Mcp-Param-* headers a tool's signed schema asks for from the
// canonical arguments: the bytes that were hashed, approved and are forwarded. The upstream
// server's own tool list is never consulted.
func paramHeaders(schema, args json.RawMessage) (map[string]string, error) {
	if !bytes.Contains(schema, []byte("x-mcp-header")) {
		return nil, nil
	}
	params, err := tools.HeaderParams(schema)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(params))
	for _, p := range params {
		v := doc
		for _, k := range p.Path {
			m, _ := v.(map[string]any)
			v = m[k]
		}
		if v == nil {
			continue // absent or null: the header is omitted
		}
		s, err := headerText(v)
		if err != nil {
			return nil, err
		}
		out["Mcp-Param-"+p.Name] = encodeHeader(s)
	}
	return out, nil
}

// headerText is the string form of one argument value.
func headerText(v any) (string, error) {
	switch v := v.(type) {
	case string:
		return v, nil
	case bool:
		if v {
			return "true", nil
		}
		return "false", nil
	case json.Number:
		// The schema already says integer, and every integer in range is exact as a float64.
		f, err := v.Float64()
		if err != nil || f != math.Trunc(f) || math.Abs(f) > maxSafeInteger {
			return "", errHeaderValue
		}
		return strconv.FormatInt(int64(f), 10), nil
	}
	return "", errHeaderValue
}

// encodeHeader returns s when it is a plain header value, else the specification's Base64
// form. Control characters, CR and LF included, therefore never reach a header.
func encodeHeader(s string) string {
	plain := s == strings.TrimSpace(s) && !(strings.HasPrefix(s, "=?base64?") && strings.HasSuffix(s, "?="))
	for i := 0; plain && i < len(s); i++ {
		plain = s[i] >= 0x20 && s[i] <= 0x7e
	}
	if plain {
		return s
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
}

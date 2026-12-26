package protocol

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/666OS/m-ui/internal/errs"
)

const MaxOutboundURILen = 16 * 1024

type ParsedOutboundURI struct {
	Name     string         `json:"name,omitempty"`
	Type     string         `json:"type"`
	Server   string         `json:"server"`
	Port     int            `json:"port"`
	Config   OutboundConfig `json:"config"`
	Warnings []string       `json:"warnings,omitempty"`
}

const (
	warnInsecureTLS = "TLS certificate verification is disabled (insecure). Confirm this node is trusted."
	msgSingleURI    = "Only a single URI is supported; remove line breaks and control characters."
	msgSubURL       = "Subscription URLs and web pages are not supported. Paste a proxy node URI."
)

type queryReader struct {
	values url.Values
	used   map[string]struct{}
}

func newQueryReader(rawQuery string) (*queryReader, error) {
	if rawQuery == "" {
		return &queryReader{values: url.Values{}, used: map[string]struct{}{}}, nil
	}
	v, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errs.New(errs.CodeValidationError, "Invalid URI query parameters.", "Check the share link formatting.", nil)
	}
	for k, vals := range v {
		if hasControlChar(k) {
			return nil, uriErr("Invalid control character in URI query parameter.", "Remove line breaks and control characters from the share URI.")
		}
		for _, val := range vals {
			if hasControlChar(val) {
				return nil, uriErr("Invalid control character in URI query parameter.", "Remove line breaks and control characters from the share URI.")
			}
		}
	}
	return &queryReader{values: v, used: make(map[string]struct{}, len(v))}, nil
}

func (q *queryReader) get(key string) string {
	q.used[key] = struct{}{}
	return strings.TrimSpace(q.values.Get(key))
}

func (q *queryReader) getAny(keys ...string) string {
	for _, k := range keys {
		q.used[k] = struct{}{}
	}
	for _, k := range keys {
		if val := strings.TrimSpace(q.values.Get(k)); val != "" {
			return val
		}
	}
	return ""
}

func (q *queryReader) has(key string) bool {
	_, ok := q.values[key]
	return ok
}

func (q *queryReader) mark(keys ...string) {
	for _, k := range keys {
		q.used[k] = struct{}{}
	}
}

func (q *queryReader) unknownKeys() []string {
	var out []string
	for k := range q.values {
		if _, ok := q.used[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func (q *queryReader) warnUnknown(warnings *[]string) {
	n := len(q.unknownKeys())
	if n == 1 {
		*warnings = append(*warnings, "Ignored 1 unsupported parameter.")
	} else if n > 1 {
		*warnings = append(*warnings, fmt.Sprintf("Ignored %d unsupported parameters.", n))
	}
}

func parseURIBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func splitALPN(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		item := strings.TrimSpace(p)
		if item != "" && !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty base64")
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if out, err := enc.DecodeString(s); err == nil {
			return out, nil
		}
	}
	return nil, fmt.Errorf("invalid base64")
}

func parseURLPort(u *url.URL, defaultPort int) (int, error) {
	portStr := strings.TrimSpace(u.Port())
	if portStr == "" {
		if defaultPort > 0 {
			return defaultPort, nil
		}
		return 0, errs.New(errs.CodeValidationError, "Server port is required in the share URI.", "Include :port after the server host.", nil)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, errs.New(errs.CodeValidationError, "Port must be between 1 and 65535.", "Check the server port in the share URI.", nil)
	}
	return port, nil
}

func parseFlexInt(raw json.RawMessage, minVal, maxVal int) (int, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == `""` {
		return 0, nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < minVal || n > maxVal {
			return 0, fmt.Errorf("value out of range")
		}
		return n, nil
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		if n < minVal || n > maxVal {
			return 0, fmt.Errorf("value out of range")
		}
		return n, nil
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil {
		return 0, err
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return 0, fmt.Errorf("non-integer value")
	}
	if f < float64(minVal) || f > float64(maxVal) {
		return 0, fmt.Errorf("value out of range")
	}
	return int(f), nil
}

func extractURIFragment(raw string) string {
	idx := strings.LastIndexByte(raw, '#')
	if idx < 0 {
		return ""
	}
	rawFrag := raw[idx+1:]
	if unesc, err := url.QueryUnescape(rawFrag); err == nil {
		return strings.TrimSpace(unesc)
	}
	return strings.TrimSpace(rawFrag)
}

func uriErr(msg, hint string) error {
	return errs.New(errs.CodeValidationError, msg, hint, nil)
}

func applyQueryTransportAndSecurity(proto string, q *queryReader, cfg *OutboundConfig, warnings *[]string, defaultSec string, allowReality bool, allowFlow bool) error {
	trType := strings.ToLower(q.getAny("type", "net"))
	switch trType {
	case "", "tcp", "raw":
		cfg.Transport = TransportSpec{Type: TransportRaw}
	case "ws":
		wsPath := q.get("path")
		if wsPath == "" {
			wsPath = "/"
		}
		cfg.Transport = TransportSpec{Type: TransportWS, WSPath: wsPath}
		if host := q.get("host"); host != "" {
			cfg.WSHeaders = map[string]string{"Host": host}
		}
	case "grpc":
		svc := q.getAny("serviceName", "service_name", "path")
		cfg.Transport = TransportSpec{Type: TransportGRPC, GRPCServiceName: svc}
	default:
		return uriErr(fmt.Sprintf("Unsupported %s transport %q.", proto, trType), "Only tcp/raw, ws, and grpc transports are supported.")
	}

	secMode := strings.ToLower(q.get("security"))
	if secMode == "" {
		secMode = defaultSec
	}
	sni := q.getAny("sni", "peer")
	fp := q.getAny("fp", "client-fingerprint")
	alpn := splitALPN(q.get("alpn"))
	insecure := parseURIBool(q.getAny("allowInsecure", "insecure", "allow_insecure"))

	switch secMode {
	case SecurityNone:
		cfg.Security = SecuritySpec{Mode: SecurityNone}
	case SecurityTLS:
		cfg.Security = SecuritySpec{Mode: SecurityTLS, ALPN: alpn}
		if sni != "" || fp != "" || insecure {
			cfg.TLS = &OutboundTLSOptions{
				ServerName:        sni,
				ClientFingerprint: fp,
				SkipCertVerify:    insecure,
			}
		}
		if insecure {
			*warnings = append(*warnings, warnInsecureTLS)
		}
	case SecurityReality:
		if !allowReality {
			return uriErr(fmt.Sprintf("%s does not support Reality security.", proto), "Use TLS security for this protocol.")
		}
		pbk := q.get("pbk")
		sid := q.get("sid")
		var sniList, sidList []string
		if sni != "" {
			sniList = []string{sni}
		}
		if sid != "" {
			sidList = []string{sid}
		}
		cfg.Security = SecuritySpec{
			Mode: SecurityReality,
			Reality: &RealitySpec{
				PublicKey:   pbk,
				ServerNames: sniList,
				ShortIDs:    sidList,
			},
		}
		cfg.TLS = &OutboundTLSOptions{
			ServerName:        sni,
			ClientFingerprint: fp,
		}
	default:
		return uriErr(fmt.Sprintf("Unsupported %s security mode %q.", proto, secMode), "Use tls, reality, or none.")
	}

	if allowFlow {
		if flow := q.get("flow"); flow != "" {
			cfg.Flow = flow
		}
	}
	return nil
}

func parseStandardProxyURL(raw string, proto string) (*url.URL, *queryReader, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, uriErr(fmt.Sprintf("Invalid %s URI format.", proto), "Check the share link syntax and try again.")
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, nil, uriErr(fmt.Sprintf("Missing server host in %s URI.", proto), "Include a server hostname or IP address.")
	}
	q, err := newQueryReader(u.RawQuery)
	if err != nil {
		return nil, nil, err
	}
	return u, q, nil
}

func validateDecodedURIStrings(p ParsedOutboundURI) error {
	check := func(field, val string) error {
		if hasControlChar(val) {
			return uriErr(fmt.Sprintf("Invalid control character in %s field.", field), "Remove line breaks and control characters from the share URI.")
		}
		return nil
	}
	for _, pair := range [][2]string{
		{"server", p.Server},
		{"username", p.Config.Username},
		{"password", p.Config.Password},
		{"UUID", p.Config.UUID},
		{"flow", p.Config.Flow},
		{"cipher", p.Config.Cipher},
		{"WebSocket path", p.Config.Transport.WSPath},
		{"gRPC service name", p.Config.Transport.GRPCServiceName},
	} {
		if err := check(pair[0], pair[1]); err != nil {
			return err
		}
	}
	for k, v := range p.Config.WSHeaders {
		if err := check("WebSocket header", k); err != nil {
			return err
		}
		if err := check("WebSocket header", v); err != nil {
			return err
		}
	}
	if p.Config.TLS != nil {
		if err := check("TLS server name", p.Config.TLS.ServerName); err != nil {
			return err
		}
		if err := check("client fingerprint", p.Config.TLS.ClientFingerprint); err != nil {
			return err
		}
	}
	for _, a := range p.Config.Security.ALPN {
		if err := check("ALPN", a); err != nil {
			return err
		}
	}
	if p.Config.Security.Reality != nil {
		if err := check("Reality public key", p.Config.Security.Reality.PublicKey); err != nil {
			return err
		}
		for _, s := range p.Config.Security.Reality.ServerNames {
			if err := check("Reality server name", s); err != nil {
				return err
			}
		}
		for _, s := range p.Config.Security.Reality.ShortIDs {
			if err := check("Reality short ID", s); err != nil {
				return err
			}
		}
	}
	for k, v := range p.Config.Options {
		if err := check("option key", k); err != nil {
			return err
		}
		switch tv := v.(type) {
		case string:
			if err := check("option value", tv); err != nil {
				return err
			}
		case []string:
			for _, item := range tv {
				if err := check("option value", item); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func ParseOutboundURI(raw string) (ParsedOutboundURI, error) {
	if len(raw) > MaxOutboundURILen {
		return ParsedOutboundURI{}, uriErr("Share URI exceeds the 16 KB limit.", "Provide a single proxy share link under 16 KB.")
	}
	if hasControlChar(raw) {
		return ParsedOutboundURI{}, uriErr(msgSingleURI, "Paste a single-line proxy share URI.")
	}
	trimmed := strings.Trim(raw, " ")
	if trimmed == "" {
		return ParsedOutboundURI{}, uriErr("Share URI is required.", "Paste a supported proxy share link.")
	}

	sep := strings.Index(trimmed, "://")
	if sep <= 0 {
		return ParsedOutboundURI{}, uriErr("Invalid URI: missing scheme.", "Paste a proxy URI such as vless://, vmess://, trojan://, or ss://.")
	}
	scheme := strings.ToLower(trimmed[:sep])

	var (
		parsed ParsedOutboundURI
		err    error
	)
	switch scheme {
	case "vless":
		parsed, err = parseVLESSURI(trimmed)
	case "vmess":
		parsed, err = parseVMessURI(trimmed)
	case "trojan":
		parsed, err = parseTrojanURI(trimmed)
	case "ss":
		parsed, err = parseSSURI(trimmed)
	case "hysteria2", "hy2":
		parsed, err = parseHysteria2URI(trimmed)
	case "tuic":
		parsed, err = parseTUICURI(trimmed)
	case "anytls":
		parsed, err = parseAnyTLSURI(trimmed)
	case "socks5", "socks":
		parsed, err = parseSocks5URI(trimmed, scheme)
	case "http", "https":
		parsed, err = parseHTTPURI(trimmed, scheme)
	case "tt":
		parsed, err = parseTrustTunnelURI(trimmed)
	case "snell":
		parsed, err = parseSnellURI(trimmed)
	case "mierus", "mieru":
		parsed, err = parseMieruURI(trimmed)
	case "shadowquic":
		parsed, err = parseShadowQUICURI(trimmed)
	case "wireguard", "wg", "ssh", "ssr", "hysteria", "naive+https", "naive+quic", "juicity":
		return ParsedOutboundURI{}, uriErr(fmt.Sprintf("Unsupported outbound protocol %q.", scheme), "Choose one of the supported outbound protocols.")
	default:
		return ParsedOutboundURI{}, uriErr(fmt.Sprintf("Unsupported URI scheme %q.", scheme), "Paste a supported proxy share URI.")
	}
	if err != nil {
		return ParsedOutboundURI{}, err
	}

	if err := validateDecodedURIStrings(parsed); err != nil {
		return ParsedOutboundURI{}, err
	}

	// Validate normalized fields through the canonical outbound validator using a neutral name
	// so fragment issues never block importing server/credential fields.
	norm, err := NormalizeAndValidateOutbound(OutboundSpec{
		Name:    "out-1",
		Type:    parsed.Type,
		Server:  parsed.Server,
		Port:    parsed.Port,
		Enabled: true,
		Config:  parsed.Config,
	})
	if err != nil {
		return ParsedOutboundURI{}, sanitizeURIValidationErr(parsed.Type, err)
	}
	parsed.Type = norm.Type
	parsed.Server = norm.Server
	parsed.Port = norm.Port
	parsed.Config = norm.Config

	if name := strings.TrimSpace(extractURIFragment(trimmed)); parsed.Type != OutboundVMess || strings.TrimSpace(parsed.Name) == "" {
		if name != "" {
			parsed.Name = name
		}
	}
	if name := strings.TrimSpace(parsed.Name); name != "" {
		if err := ValidateRouteName("Outbound", name); err != nil {
			parsed.Name = ""
			if IsReservedProxyName(name) {
				parsed.Warnings = append(parsed.Warnings, "URI name is a reserved built-in name and was ignored; kept the current name.")
			} else {
				parsed.Warnings = append(parsed.Warnings, "URI name contains unsupported characters and was ignored; kept the current name.")
			}
		} else {
			parsed.Name = name
		}
	}

	return parsed, nil
}

func sanitizeURIValidationErr(proto string, err error) error {
	ae, ok := err.(*errs.AppError)
	if !ok {
		return uriErr(fmt.Sprintf("Invalid %s URI fields.", proto), "Check the share link parameters.")
	}
	// Avoid echoing raw credentials/fragments if any validator error quotes a field value.
	return errs.New(ae.Code, ae.Message, ae.Hint, nil)
}

func parseVLESSURI(raw string) (ParsedOutboundURI, error) {
	u, q, err := parseStandardProxyURL(raw, "VLESS")
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	uuid := strings.TrimSpace(u.User.Username())
	if uuid == "" {
		return ParsedOutboundURI{}, uriErr("Missing UUID in VLESS URI.", "Include the UUID before @ in vless://uuid@host:port.")
	}
	port, err := parseURLPort(u, 443)
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	var warnings []string
	cfg := OutboundConfig{UUID: uuid}
	if enc := strings.ToLower(q.get("encryption")); enc != "" && enc != "none" {
		warnings = append(warnings, "VLESS encryption parameter is not supported and was ignored.")
	}
	if err := applyQueryTransportAndSecurity("VLESS", q, &cfg, &warnings, SecurityNone, true, true); err != nil {
		return ParsedOutboundURI{}, err
	}
	q.warnUnknown(&warnings)
	return ParsedOutboundURI{Name: u.Fragment, Type: OutboundVLESS, Server: u.Hostname(), Port: port, Config: cfg, Warnings: warnings}, nil
}

func parseTrojanURI(raw string) (ParsedOutboundURI, error) {
	u, q, err := parseStandardProxyURL(raw, "Trojan")
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	password := u.User.Username()
	if hasPass := false; u.User != nil {
		if _, hasPass = u.User.Password(); hasPass {
			p, _ := u.User.Password()
			password = password + ":" + p
		}
	}
	if strings.TrimSpace(password) == "" {
		return ParsedOutboundURI{}, uriErr("Missing password in Trojan URI.", "Include the password before @ in trojan://password@host:port.")
	}
	port, err := parseURLPort(u, 443)
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	var warnings []string
	cfg := OutboundConfig{Password: password}
	if err := applyQueryTransportAndSecurity("Trojan", q, &cfg, &warnings, SecurityTLS, true, false); err != nil {
		return ParsedOutboundURI{}, err
	}
	q.warnUnknown(&warnings)
	return ParsedOutboundURI{Name: u.Fragment, Type: OutboundTrojan, Server: u.Hostname(), Port: port, Config: cfg, Warnings: warnings}, nil
}

func parseVMessURI(raw string) (ParsedOutboundURI, error) {
	rest := raw[len("vmess://"):]
	frag := ""
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		if unesc, err := url.QueryUnescape(rest[idx+1:]); err == nil {
			frag = strings.TrimSpace(unesc)
		} else {
			frag = strings.TrimSpace(rest[idx+1:])
		}
		rest = rest[:idx]
	}
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		rest = rest[:idx]
	}
	body, err := decodeBase64Flexible(rest)
	if err != nil {
		return ParsedOutboundURI{}, uriErr("Invalid base64 payload in VMess URI.", "Provide a standard v2rayN base64 JSON vmess:// link.")
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(body, &rawMap); err != nil {
		return ParsedOutboundURI{}, uriErr("Invalid JSON payload in VMess URI.", "Provide a standard v2rayN base64 JSON vmess:// link.")
	}
	getStr := func(k string) string {
		r, ok := rawMap[k]
		if !ok {
			return ""
		}
		var s string
		if err := json.Unmarshal(r, &s); err == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	server := getStr("add")
	if server == "" {
		return ParsedOutboundURI{}, uriErr("Missing server address (add) in VMess URI.", "Check the vmess:// payload.")
	}
	port, err := parseFlexInt(rawMap["port"], 1, 65535)
	if err != nil || port < 1 || port > 65535 {
		return ParsedOutboundURI{}, uriErr("Invalid port in VMess URI.", "Port must be between 1 and 65535.")
	}
	uuid := getStr("id")
	if uuid == "" {
		return ParsedOutboundURI{}, uriErr("Missing UUID (id) in VMess URI.", "Check the vmess:// payload.")
	}
	aid, err := parseFlexInt(rawMap["aid"], 0, 65535)
	if err != nil || aid < 0 {
		return ParsedOutboundURI{}, uriErr("Invalid alterId (aid) in VMess URI.", "Alter ID must be an integer between 0 and 65535.")
	}
	name := getStr("ps")
	if name == "" {
		name = frag
	}

	var warnings []string
	cfg := OutboundConfig{
		UUID:    uuid,
		AlterID: aid,
		Cipher:  getStr("scy"),
	}
	if cfg.Cipher == "" {
		cfg.Cipher = VMessCipherAuto
	}

	netType := strings.ToLower(getStr("net"))
	path := getStr("path")
	host := getStr("host")
	switch netType {
	case "", "tcp", "raw":
		cfg.Transport = TransportSpec{Type: TransportRaw}
	case "ws":
		if path == "" {
			path = "/"
		}
		cfg.Transport = TransportSpec{Type: TransportWS, WSPath: path}
		if host != "" {
			cfg.WSHeaders = map[string]string{"Host": host}
		}
	case "grpc":
		cfg.Transport = TransportSpec{Type: TransportGRPC, GRPCServiceName: path}
	default:
		return ParsedOutboundURI{}, uriErr(fmt.Sprintf("Unsupported VMess transport %q.", netType), "Only tcp/raw, ws, and grpc transports are supported.")
	}

	tlsMode := strings.ToLower(getStr("tls"))
	sni := getStr("sni")
	fp := getStr("fp")
	alpn := splitALPN(getStr("alpn"))
	insecure := parseURIBool(getStr("allowInsecure")) || parseURIBool(getStr("insecure"))

	switch tlsMode {
	case "", "none":
		cfg.Security = SecuritySpec{Mode: SecurityNone}
	case "tls":
		cfg.Security = SecuritySpec{Mode: SecurityTLS, ALPN: alpn}
		if sni != "" || fp != "" || insecure {
			cfg.TLS = &OutboundTLSOptions{
				ServerName:        sni,
				ClientFingerprint: fp,
				SkipCertVerify:    insecure,
			}
		}
		if insecure {
			warnings = append(warnings, warnInsecureTLS)
		}
	case "reality":
		pbk := getStr("pbk")
		sid := getStr("sid")
		var sniList, sidList []string
		if sni != "" {
			sniList = []string{sni}
		}
		if sid != "" {
			sidList = []string{sid}
		}
		cfg.Security = SecuritySpec{
			Mode:    SecurityReality,
			Reality: &RealitySpec{PublicKey: pbk, ServerNames: sniList, ShortIDs: sidList},
		}
		cfg.TLS = &OutboundTLSOptions{ServerName: sni, ClientFingerprint: fp}
	default:
		return ParsedOutboundURI{}, uriErr(fmt.Sprintf("Unsupported VMess TLS mode %q.", tlsMode), "Use none, tls, or reality.")
	}

	if obfsType := strings.ToLower(getStr("type")); obfsType != "" && obfsType != "none" {
		warnings = append(warnings, "Ignored unsupported VMess header type.")
	}
	known := map[string]struct{}{
		"v": {}, "ps": {}, "add": {}, "port": {}, "id": {}, "aid": {}, "scy": {},
		"net": {}, "type": {}, "host": {}, "path": {}, "tls": {}, "sni": {}, "fp": {},
		"alpn": {}, "allowInsecure": {}, "insecure": {}, "pbk": {}, "sid": {},
	}
	extraCount := 0
	for k := range rawMap {
		if _, ok := known[k]; !ok {
			extraCount++
		}
	}
	if extraCount == 1 {
		warnings = append(warnings, "Ignored 1 unsupported parameter.")
	} else if extraCount > 1 {
		warnings = append(warnings, fmt.Sprintf("Ignored %d unsupported parameters.", extraCount))
	}

	return ParsedOutboundURI{Name: name, Type: OutboundVMess, Server: server, Port: port, Config: cfg, Warnings: warnings}, nil
}

func parseSSURI(raw string) (ParsedOutboundURI, error) {
	rest := raw[len("ss://"):]
	frag := ""
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		if unesc, err := url.QueryUnescape(rest[idx+1:]); err == nil {
			frag = strings.TrimSpace(unesc)
		} else {
			frag = strings.TrimSpace(rest[idx+1:])
		}
		rest = rest[:idx]
	}
	rawQuery := ""
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		rawQuery = rest[idx+1:]
		rest = rest[:idx]
	}
	q, err := newQueryReader(rawQuery)
	if err != nil {
		return ParsedOutboundURI{}, err
	}

	var userInfo, hostPort string
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		// SIP002: base64(method:password)@host:port or plain method:password@host:port.
		rawUser := rest[:at]
		hostPort = rest[at+1:]
		if unesc, err := url.PathUnescape(rawUser); err == nil {
			rawUser = unesc
		}
		if strings.Contains(rawUser, ":") {
			userInfo = rawUser
		} else {
			decoded, dErr := decodeBase64Flexible(rawUser)
			if dErr != nil {
				return ParsedOutboundURI{}, uriErr("Invalid Shadowsocks credentials encoding.", "Check the userinfo portion of the ss:// URI.")
			}
			userInfo = string(decoded)
		}
	} else {
		// Legacy format: base64(method:password@host:port).
		decoded, dErr := decodeBase64Flexible(rest)
		if dErr != nil {
			return ParsedOutboundURI{}, uriErr("Invalid legacy Shadowsocks base64 URI.", "Provide a valid SIP002 or legacy ss:// URI.")
		}
		inner := string(decoded)
		lastAt := strings.LastIndexByte(inner, '@')
		if lastAt <= 0 {
			return ParsedOutboundURI{}, uriErr("Malformed Shadowsocks URI payload.", "Expected method:password@host:port.")
		}
		userInfo = inner[:lastAt]
		hostPort = inner[lastAt+1:]
	}

	cipher, password, ok := strings.Cut(userInfo, ":")
	if !ok || strings.TrimSpace(cipher) == "" || strings.TrimSpace(password) == "" {
		return ParsedOutboundURI{}, uriErr("Missing cipher or password in Shadowsocks URI.", "Expected method:password.")
	}
	if slash := strings.IndexByte(hostPort, '/'); slash >= 0 {
		hostPort = hostPort[:slash]
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil || strings.TrimSpace(host) == "" {
		return ParsedOutboundURI{}, uriErr("Invalid server host:port in Shadowsocks URI.", "Include host:port (wrap IPv6 addresses in brackets).")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return ParsedOutboundURI{}, uriErr("Invalid port in Shadowsocks URI.", "Port must be between 1 and 65535.")
	}

	var warnings []string
	if q.get("plugin") != "" || q.has("plugin") {
		warnings = append(warnings, "Shadowsocks plugin parameter is not supported and was ignored.")
	}
	q.warnUnknown(&warnings)

	return ParsedOutboundURI{
		Name:   frag,
		Type:   OutboundShadowsocks,
		Server: host,
		Port:   port,
		Config: OutboundConfig{
			Cipher:   strings.TrimSpace(cipher),
			Password: strings.TrimSpace(password),
		},
		Warnings: warnings,
	}, nil
}

func parseHysteria2URI(raw string) (ParsedOutboundURI, error) {
	u, q, err := parseStandardProxyURL(raw, "Hysteria2")
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	password := u.User.Username()
	if p, ok := u.User.Password(); ok {
		password = password + ":" + p
	}
	if strings.TrimSpace(password) == "" {
		return ParsedOutboundURI{}, uriErr("Missing password in Hysteria2 URI.", "Include the password before @ in hysteria2://password@host:port.")
	}
	port, err := parseURLPort(u, 443)
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	var warnings []string
	sni := q.getAny("sni", "peer")
	alpn := splitALPN(q.get("alpn"))
	insecure := parseURIBool(q.getAny("insecure", "allowInsecure", "allow_insecure"))
	rawObfs := strings.ToLower(q.get("obfs"))
	rawObfsPass := q.get("obfs-password")
	var opts map[string]any
	switch rawObfs {
	case "":
		if rawObfsPass != "" {
			warnings = append(warnings, "Hysteria2 obfs-password without obfs=salamander was ignored.")
		}
	case "salamander":
		if rawObfsPass == "" {
			return ParsedOutboundURI{}, uriErr("Hysteria2 obfs=salamander requires obfs-password.", "Include obfs-password in the share URI or remove obfs.")
		}
		opts = map[string]any{
			"obfs":          "salamander",
			"obfs_password": rawObfsPass,
		}
	default:
		warnings = append(warnings, "Unsupported Hysteria2 obfs type was ignored.")
	}
	if q.get("mport") != "" || q.has("mport") {
		warnings = append(warnings, "Hysteria2 port hopping (mport) is not supported by the outbound form and were ignored.")
	}
	if q.get("pinSHA256") != "" || q.has("pinSHA256") {
		warnings = append(warnings, "Hysteria2 certificate pinning (pinSHA256) is not supported by the outbound form and was ignored.")
	}
	q.mark("mport", "pinSHA256")
	q.warnUnknown(&warnings)

	cfg := OutboundConfig{
		Password: password,
		Security: SecuritySpec{Mode: SecurityTLS, ALPN: alpn},
		Options:  opts,
	}
	if sni != "" || insecure {
		cfg.TLS = &OutboundTLSOptions{ServerName: sni, SkipCertVerify: insecure}
	}
	if insecure {
		warnings = append(warnings, warnInsecureTLS)
	}
	return ParsedOutboundURI{Name: u.Fragment, Type: OutboundHysteria2, Server: u.Hostname(), Port: port, Config: cfg, Warnings: warnings}, nil
}

func parseTUICURI(raw string) (ParsedOutboundURI, error) {
	u, q, err := parseStandardProxyURL(raw, "TUIC")
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	uuid := strings.TrimSpace(u.User.Username())
	password, _ := u.User.Password()
	if uuid == "" || strings.TrimSpace(password) == "" {
		return ParsedOutboundURI{}, uriErr("Missing UUID or password in TUIC URI.", "Expected tuic://uuid:password@host:port.")
	}
	port, err := parseURLPort(u, 443)
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	var warnings []string
	sni := q.getAny("sni", "peer")
	alpn := splitALPN(q.get("alpn"))
	insecure := parseURIBool(q.getAny("allow_insecure", "allowInsecure", "insecure"))
	var opts map[string]any
	if rawCC := strings.ToLower(q.getAny("congestion_control", "congestion-control", "congestion-controller")); rawCC != "" {
		switch rawCC {
		case "cubic", "new_reno", "bbr":
			opts = map[string]any{"congestion_controller": rawCC}
		default:
			warnings = append(warnings, "Unsupported TUIC congestion_control value was ignored.")
		}
	}
	q.warnUnknown(&warnings)

	cfg := OutboundConfig{
		UUID:     uuid,
		Password: password,
		Security: SecuritySpec{Mode: SecurityTLS, ALPN: alpn},
		Options:  opts,
	}
	if sni != "" || insecure {
		cfg.TLS = &OutboundTLSOptions{ServerName: sni, SkipCertVerify: insecure}
	}
	if insecure {
		warnings = append(warnings, warnInsecureTLS)
	}
	return ParsedOutboundURI{Name: u.Fragment, Type: OutboundTUIC, Server: u.Hostname(), Port: port, Config: cfg, Warnings: warnings}, nil
}

func parseAnyTLSURI(raw string) (ParsedOutboundURI, error) {
	u, q, err := parseStandardProxyURL(raw, "AnyTLS")
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	password := u.User.Username()
	if p, ok := u.User.Password(); ok {
		password = password + ":" + p
	}
	if strings.TrimSpace(password) == "" {
		return ParsedOutboundURI{}, uriErr("Missing password in AnyTLS URI.", "Expected anytls://password@host:port.")
	}
	port, err := parseURLPort(u, 443)
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	var warnings []string
	sni := q.getAny("sni", "peer")
	fp := q.getAny("fp", "client-fingerprint")
	alpn := splitALPN(q.get("alpn"))
	insecure := parseURIBool(q.getAny("insecure", "allowInsecure", "allow_insecure"))
	q.warnUnknown(&warnings)

	cfg := OutboundConfig{
		Password: password,
		Security: SecuritySpec{Mode: SecurityTLS, ALPN: alpn},
	}
	if sni != "" || fp != "" || insecure {
		cfg.TLS = &OutboundTLSOptions{ServerName: sni, ClientFingerprint: fp, SkipCertVerify: insecure}
	}
	if insecure {
		warnings = append(warnings, warnInsecureTLS)
	}
	return ParsedOutboundURI{Name: u.Fragment, Type: OutboundAnyTLS, Server: u.Hostname(), Port: port, Config: cfg, Warnings: warnings}, nil
}

func parseSocks5URI(raw string, scheme string) (ParsedOutboundURI, error) {
	u, q, err := parseStandardProxyURL(raw, "SOCKS5")
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	port, err := parseURLPort(u, 1080)
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	var username, password string
	if u.User != nil {
		username = u.User.Username()
		var hasPass bool
		password, hasPass = u.User.Password()
		if !hasPass && scheme == "socks" && username != "" {
			if decoded, dErr := decodeBase64Flexible(username); dErr == nil {
				if du, dp, ok := strings.Cut(string(decoded), ":"); ok {
					username, password = du, dp
				}
			}
		}
	}
	var warnings []string
	secMode := SecurityNone
	if parseURIBool(q.get("tls")) {
		secMode = SecurityTLS
	}
	sni := q.getAny("sni", "peer")
	insecure := parseURIBool(q.getAny("allowInsecure", "insecure", "allow_insecure"))
	q.warnUnknown(&warnings)

	cfg := OutboundConfig{
		Username: username,
		Password: password,
		Security: SecuritySpec{Mode: secMode},
	}
	if secMode == SecurityTLS {
		if sni != "" || insecure {
			cfg.TLS = &OutboundTLSOptions{ServerName: sni, SkipCertVerify: insecure}
		}
		if insecure {
			warnings = append(warnings, warnInsecureTLS)
		}
	}
	return ParsedOutboundURI{Name: u.Fragment, Type: OutboundSocks5, Server: u.Hostname(), Port: port, Config: cfg, Warnings: warnings}, nil
}

func parseHTTPURI(raw string, scheme string) (ParsedOutboundURI, error) {
	u, q, err := parseStandardProxyURL(raw, strings.ToUpper(scheme))
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	hasPath := u.Path != "" && u.Path != "/"
	if u.User == nil && (hasPath || u.RawQuery != "" || u.Port() == "") {
		return ParsedOutboundURI{}, uriErr(msgSubURL, "Use http(s)://user:pass@host:port or http(s)://host:port for an HTTP proxy outbound.")
	}
	defaultPort := 80
	secMode := SecurityNone
	if scheme == "https" {
		defaultPort = 443
		secMode = SecurityTLS
	}
	port, err := parseURLPort(u, defaultPort)
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	var username, password string
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
	}
	var warnings []string
	if hasPath {
		warnings = append(warnings, "URI path is not supported for HTTP proxy outbounds and was ignored.")
	}
	sni := q.getAny("sni", "peer")
	insecure := parseURIBool(q.getAny("allowInsecure", "insecure", "allow_insecure"))
	q.warnUnknown(&warnings)

	cfg := OutboundConfig{
		Username: username,
		Password: password,
		Security: SecuritySpec{Mode: secMode},
	}
	if secMode == SecurityTLS {
		if sni != "" || insecure {
			cfg.TLS = &OutboundTLSOptions{ServerName: sni, SkipCertVerify: insecure}
		}
		if insecure {
			warnings = append(warnings, warnInsecureTLS)
		}
	}
	return ParsedOutboundURI{Name: u.Fragment, Type: OutboundHTTP, Server: u.Hostname(), Port: port, Config: cfg, Warnings: warnings}, nil
}

func parseTrustTunnelURI(raw string) (ParsedOutboundURI, error) {
	tt, explicitName, err := decodeTrustTunnelURI(raw)
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	var warnings []string
	var server string
	var port int
	if len(tt.Addresses) > 0 {
		host, portStr, splitErr := net.SplitHostPort(tt.Addresses[0])
		if splitErr != nil || strings.TrimSpace(host) == "" {
			return ParsedOutboundURI{}, uriErr("Invalid TrustTunnel address.", "Expected host:port.")
		}
		p, ok := parseDigitsPort(strings.TrimSpace(portStr))
		if !ok {
			return ParsedOutboundURI{}, uriErr("Invalid TrustTunnel address port.", "Port must be between 1 and 65535.")
		}
		server = strings.TrimSpace(host)
		port = p
		if len(tt.Addresses) > 1 {
			warnings = append(warnings, "TrustTunnel URI contained multiple addresses; imported only the first address.")
		}
	} else {
		server = strings.TrimSpace(tt.Hostname)
		if server == "" {
			return ParsedOutboundURI{}, uriErr("Missing server address in TrustTunnel URI.", "Include at least one address or hostname.")
		}
		port = 443
	}

	var opts map[string]any
	if tt.UpstreamProtocol == TrustTunnelUpstreamHTTP3 {
		opts = map[string]any{"quic": true}
	}
	var tlsOpts *OutboundTLSOptions
	if tt.SNI != "" || tt.SkipVerification {
		tlsOpts = &OutboundTLSOptions{
			ServerName:     tt.SNI,
			SkipCertVerify: tt.SkipVerification,
		}
	}
	if tt.SkipVerification {
		warnings = append(warnings, warnInsecureTLS)
	}
	cfg := OutboundConfig{
		Username: tt.Username,
		Password: tt.Password,
		Security: SecuritySpec{Mode: SecurityTLS},
		TLS:      tlsOpts,
		Options:  opts,
	}
	return ParsedOutboundURI{
		Name:     explicitName,
		Type:     OutboundTrustTunnel,
		Server:   server,
		Port:     port,
		Config:   cfg,
		Warnings: warnings,
	}, nil
}

func parseSnellURI(raw string) (ParsedOutboundURI, error) {
	u, q, err := parseStandardProxyURL(raw, "Snell")
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	port, err := parseURLPort(u, 0)
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	queryPSK := q.get("psk")
	var userPSK string
	if u.User != nil {
		userPSK = u.User.Username()
		if p, ok := u.User.Password(); ok {
			userPSK = userPSK + ":" + p
		}
	}
	if hasControlChar(userPSK) {
		return ParsedOutboundURI{}, uriErr("Invalid control character in Snell PSK.", "Remove line breaks and control characters from the share URI.")
	}
	userPSK = strings.TrimSpace(userPSK)
	if queryPSK != "" && userPSK != "" && queryPSK != userPSK {
		return ParsedOutboundURI{}, uriErr("Conflicting PSK values in Snell URI.", "Provide the PSK only in query or userinfo, not both.")
	}
	psk := queryPSK
	if psk == "" {
		psk = userPSK
	}
	if psk == "" {
		return ParsedOutboundURI{}, uriErr("Missing PSK in Snell URI.", "Include psk=... or psk@host:port.")
	}

	verStr := q.getAny("version", "ver")
	ver := SnellVersion5
	if verStr != "" {
		parsedVer, vErr := strconv.Atoi(verStr)
		if vErr != nil {
			return ParsedOutboundURI{}, uriErr("Invalid Snell version.", "Use Snell version 4, 5, or 6.")
		}
		if parsedVer == 3 {
			return ParsedOutboundURI{}, uriErr("Snell version 3 is not supported.", "Use Snell version 4, 5, or 6.")
		}
		if parsedVer < SnellVersion4 || parsedVer > SnellVersion6 {
			return ParsedOutboundURI{}, uriErr("Unsupported Snell version.", "Use Snell version 4, 5, or 6.")
		}
		ver = parsedVer
	}

	var warnings []string
	opts := map[string]any{
		"psk":     psk,
		"version": ver,
	}
	rawMode := q.get("mode")
	rawObfs := q.getAny("obfs", "obfs_mode")
	rawObfsHost := q.getAny("obfs-host", "obfs_host")

	if ver == SnellVersion6 {
		if (rawObfs != "" && !strings.EqualFold(rawObfs, SnellObfsNone)) || rawObfsHost != "" {
			warnings = append(warnings, "Snell v6 does not support obfs/obfs-host parameters; they were ignored.")
		}
		if rawMode != "" {
			opts["mode"] = rawMode
		}
	} else {
		if rawMode != "" {
			warnings = append(warnings, "Snell mode parameter applies only to version 6 and was ignored.")
		}
		if rawObfs != "" {
			opts["obfs_mode"] = strings.ToLower(rawObfs)
		}
		if rawObfsHost != "" {
			opts["obfs_host"] = rawObfsHost
		}
	}

	var udpPtr *bool
	if q.has("udp") {
		udpVal := parseURIBool(q.get("udp"))
		udpPtr = &udpVal
	}
	q.warnUnknown(&warnings)

	return ParsedOutboundURI{
		Name:   u.Fragment,
		Type:   OutboundSnell,
		Server: u.Hostname(),
		Port:   port,
		Config: OutboundConfig{
			Password: psk,
			UDP:      udpPtr,
			Options:  opts,
		},
		Warnings: warnings,
	}, nil
}

func parseMieruURI(raw string) (ParsedOutboundURI, error) {
	u, q, err := parseStandardProxyURL(raw, "Mieru")
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	if u.User == nil {
		return ParsedOutboundURI{}, uriErr("Missing username or password in Mieru URI.", "Expected mierus://username:password@host?port=2999.")
	}
	username := u.User.Username()
	password, _ := u.User.Password()
	if strings.TrimSpace(username) == "" || strings.TrimSpace(password) == "" {
		return ParsedOutboundURI{}, uriErr("Missing username or password in Mieru URI.", "Expected mierus://username:password@host?port=2999.")
	}

	portQuery := q.get("port")
	portRange := q.getAny("port-range", "port_range")
	urlPort := strings.TrimSpace(u.Port())
	if portRange != "" || strings.ContainsAny(portQuery, "-,/") {
		return ParsedOutboundURI{}, uriErr("Mieru port ranges are not supported for outbound import.", "Use a single port number.")
	}
	var port int
	if portQuery != "" {
		p, pErr := strconv.Atoi(portQuery)
		if pErr != nil || p < 1 || p > 65535 {
			return ParsedOutboundURI{}, uriErr("Port must be between 1 and 65535.", "Check the port parameter in the Mieru URI.")
		}
		if urlPort != "" && urlPort != strconv.Itoa(p) {
			return ParsedOutboundURI{}, uriErr("Conflicting port values in Mieru URI.", "Provide the same port or specify it only once.")
		}
		port = p
	} else {
		port, err = parseURLPort(u, 0)
		if err != nil {
			return ParsedOutboundURI{}, err
		}
	}

	opts := map[string]any{}
	if tr := q.getAny("protocol", "transport"); tr != "" {
		opts["transport"] = tr
	}
	if mux := q.get("multiplexing"); mux != "" {
		opts["multiplexing"] = mux
	}
	if hs := q.getAny("handshake-mode", "handshake_mode"); hs != "" {
		opts["handshake_mode"] = hs
	}
	if pat := q.getAny("traffic-pattern", "traffic_pattern"); pat != "" {
		opts["traffic_pattern"] = pat
	}
	q.mark("profile")

	var warnings []string
	q.warnUnknown(&warnings)

	return ParsedOutboundURI{
		Name:   u.Fragment,
		Type:   OutboundMieru,
		Server: u.Hostname(),
		Port:   port,
		Config: OutboundConfig{
			Username: username,
			Password: password,
			Options:  opts,
		},
		Warnings: warnings,
	}, nil
}

func parseShadowQUICURI(raw string) (ParsedOutboundURI, error) {
	u, q, err := parseStandardProxyURL(raw, "ShadowQUIC")
	if err != nil {
		return ParsedOutboundURI{}, err
	}
	if u.User == nil {
		return ParsedOutboundURI{}, uriErr("Missing username or password in ShadowQUIC URI.", "Expected shadowquic://username:password@host:port.")
	}
	username := u.User.Username()
	password, _ := u.User.Password()
	if strings.TrimSpace(username) == "" || strings.TrimSpace(password) == "" {
		return ParsedOutboundURI{}, uriErr("Missing username or password in ShadowQUIC URI.", "Expected shadowquic://username:password@host:port.")
	}
	port, err := parseURLPort(u, 443)
	if err != nil {
		return ParsedOutboundURI{}, err
	}

	opts := map[string]any{}
	if sni := q.getAny("sni", "peer"); sni != "" {
		opts["sni"] = sni
	}
	if alpn := splitALPN(q.get("alpn")); len(alpn) > 0 {
		opts["alpn"] = alpn
	}
	if zr := q.getAny("zero-rtt", "zero_rtt"); zr != "" {
		opts["zero_rtt"] = parseURIBool(zr)
	}
	if cc := q.getAny("congestion-controller", "congestion_controller"); cc != "" {
		opts["congestion_controller"] = cc
	}

	var warnings []string
	q.warnUnknown(&warnings)

	return ParsedOutboundURI{
		Name:   u.Fragment,
		Type:   OutboundShadowQUIC,
		Server: u.Hostname(),
		Port:   port,
		Config: OutboundConfig{
			Username: username,
			Password: password,
			Options:  opts,
		},
		Warnings: warnings,
	}, nil
}

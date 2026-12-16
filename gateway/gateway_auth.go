package main

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type gatewayClaims struct {
	subject string
	id      string
	role    string
}

func gatewayNumber(value any) (float64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	valueFloat, err := number.Float64()
	return valueFloat, err == nil && !math.IsInf(valueFloat, 0) && !math.IsNaN(valueFloat)
}

func gatewayJSONObject(data []byte) error {
	if err := gatewayCheckJSON(data); err != nil {
		return err
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil || object == nil {
		return errors.New("expected JSON object")
	}
	return nil
}

func gatewayVerifyToken(encoded string, policy *gatewayPolicy, app *gatewayApp, expectedSite string, key *rsa.PublicKey, cert *x509.Certificate, now time.Time) (gatewayClaims, error) {
	invalid := errors.New("invalid access token")
	if len(encoded) == 0 || len(encoded) > 8192 {
		return gatewayClaims{}, invalid
	}
	parts := strings.Split(encoded, ".")
	if len(parts) != 3 {
		return gatewayClaims{}, invalid
	}
	for _, part := range parts[:2] {
		data, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || gatewayJSONObject(data) != nil {
			return gatewayClaims{}, invalid
		}
	}
	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(encoded, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodRS256 || token.Header["typ"] != "at+jwt" {
			return nil, invalid
		}
		if _, ok := token.Header["crit"]; ok {
			return nil, invalid
		}
		if _, ok := token.Header["b64"]; ok {
			return nil, invalid
		}
		return key, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(policy.Issuer),
		jwt.WithAudience(policy.Audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt(),
		jwt.WithJSONNumber(), jwt.WithStrictDecoding(), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil || token == nil || !token.Valid {
		return gatewayClaims{}, invalid
	}
	validAudience := false
	switch audience := claims["aud"].(type) {
	case string:
		validAudience = audience == policy.Audience
	case []any:
		validAudience = len(audience) == 1 && audience[0] == policy.Audience
	}
	clientID, clientOK := claims["client_id"].(string)
	subject, subjectOK := claims["sub"].(string)
	id, idOK := claims["jti"].(string)
	role, roleOK := claims["role"].(string)
	scope, scopeOK := claims["scope"].(string)
	site, siteOK := claims["site"].(string)
	if !validAudience || !clientOK || clientID != policy.ClientID || !subjectOK || !gatewayIdentity(subject) ||
		!idOK || !gatewayIdentity(id) || !roleOK || role != app.Role || !scopeOK || !siteOK || site != expectedSite {
		return gatewayClaims{}, invalid
	}
	hasScope := false
	for _, item := range strings.Split(scope, " ") {
		if !gatewayIdentity(item) {
			return gatewayClaims{}, invalid
		}
		if item == app.Scope {
			hasScope = true
		}
	}
	if !hasScope {
		return gatewayClaims{}, invalid
	}
	seconds := float64(now.Unix()) + float64(now.Nanosecond())/1e9
	iat, iatOK := gatewayNumber(claims["iat"])
	exp, expOK := gatewayNumber(claims["exp"])
	authTime, authOK := gatewayNumber(claims["auth_time"])
	maxAuthAge := float64(900)
	if expectedSite == "remote" {
		maxAuthAge = 300
	}
	if !iatOK || !expOK || !authOK || iat > seconds || exp <= seconds || exp <= iat ||
		exp-iat > 300 || authTime > iat || seconds-authTime > maxAuthAge {
		return gatewayClaims{}, invalid
	}
	if value, ok := claims["nbf"]; ok {
		nbf, valid := gatewayNumber(value)
		if !valid || nbf > seconds {
			return gatewayClaims{}, invalid
		}
	}
	methods, ok := claims["amr"].([]any)
	if !ok {
		return gatewayClaims{}, invalid
	}
	mfa, hardware := false, false
	for _, value := range methods {
		method, ok := value.(string)
		if !ok || !gatewayIdentity(method) {
			return gatewayClaims{}, invalid
		}
		if method == "mfa" {
			mfa = true
		}
		if method == "hwk" {
			hardware = true
		}
	}
	confirmation, ok := claims["cnf"].(map[string]any)
	if !ok || !mfa || (expectedSite == "remote" && !hardware) {
		return gatewayClaims{}, invalid
	}
	thumbprint, ok := confirmation["x5t#S256"].(string)
	fingerprint := sha256.Sum256(cert.Raw)
	if !ok || thumbprint != base64.RawURLEncoding.EncodeToString(fingerprint[:]) {
		return gatewayClaims{}, invalid
	}
	return gatewayClaims{subject: subject, id: id, role: role}, nil
}

type gatewayDevice struct {
	Thumbprint string `json:"thumbprint"`
	Subject    string `json:"subject"`
	Compliant  *bool  `json:"compliant"`
}

type gatewaySnapshot struct {
	UpdatedAt *int64          `json:"updated_at"`
	Devices   []gatewayDevice `json:"devices"`
	Revoked   []string        `json:"revoked"`
}

func (snapshot *gatewaySnapshot) load(dir string, now time.Time) error {
	data, err := gatewayReadFile(filepath.Join(dir, "devices.json"))
	if err != nil {
		return err
	}
	if err := gatewayDecodeJSON(data, snapshot); err != nil {
		return err
	}
	if err := gatewayFields(data, "updated_at", "devices", "revoked"); err != nil {
		return err
	}
	if snapshot.UpdatedAt == nil || *snapshot.UpdatedAt <= 0 || *snapshot.UpdatedAt > now.Unix() ||
		now.Unix()-*snapshot.UpdatedAt > 900 || snapshot.Devices == nil || snapshot.Revoked == nil {
		return errors.New("invalid or stale device snapshot")
	}
	var raw struct {
		Devices []json.RawMessage `json:"devices"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	devices := make(map[string]bool, len(snapshot.Devices))
	for i, device := range snapshot.Devices {
		if err := gatewayFields(raw.Devices[i], "thumbprint", "subject", "compliant"); err != nil {
			return err
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(device.Thumbprint)
		if err != nil || len(decoded) != sha256.Size || base64.RawURLEncoding.EncodeToString(decoded) != device.Thumbprint ||
			devices[device.Thumbprint] || !gatewayIdentity(device.Subject) || device.Compliant == nil {
			return errors.New("invalid or duplicate device")
		}
		devices[device.Thumbprint] = true
	}
	revoked := make(map[string]bool, len(snapshot.Revoked))
	for _, id := range snapshot.Revoked {
		if !gatewayIdentity(id) || revoked[id] {
			return errors.New("invalid or duplicate revocation")
		}
		revoked[id] = true
	}
	return nil
}

func gatewayCheckSnapshot(dir string, cert *x509.Certificate, claims gatewayClaims, now time.Time) error {
	var snapshot gatewaySnapshot
	if err := snapshot.load(dir, now); err != nil {
		return err
	}
	for _, id := range snapshot.Revoked {
		if id == claims.id {
			return errors.New("revoked token")
		}
	}
	fingerprint := sha256.Sum256(cert.Raw)
	presented := base64.RawURLEncoding.EncodeToString(fingerprint[:])
	for _, device := range snapshot.Devices {
		if device.Thumbprint == presented && device.Subject == claims.subject && *device.Compliant {
			return nil
		}
	}
	return errors.New("unauthorized device")
}

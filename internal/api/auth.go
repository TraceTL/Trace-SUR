package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type jwtPayload struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
}

func signJWT(username, secret string, ttl time.Duration) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	bodyBytes, _ := json.Marshal(jwtPayload{
		Sub: username,
		Exp: time.Now().Add(ttl).Unix(),
	})
	body := base64.RawURLEncoding.EncodeToString(bodyBytes)
	unsigned := header + "." + body
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(unsigned))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return unsigned + "." + sig
}

func verifyJWT(token, secret string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("invalid token")
	}
	unsigned := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(unsigned))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expectedSig), []byte(parts[2])) {
		return "", errors.New("invalid signature")
	}
	rawBody, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	var p jwtPayload
	if err := json.Unmarshal(rawBody, &p); err != nil {
		return "", err
	}
	if time.Now().Unix() > p.Exp {
		return "", errors.New("token expired")
	}
	return p.Sub, nil
}

func computeEntranceToken(entrance, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("entrance:" + entrance))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

type loginRateLimiter struct {
	mu       sync.Mutex
	attempts map[string]*attemptRecord
}

type attemptRecord struct {
	fails    int
	lockedTo int64
}

func newLoginRateLimiter() *loginRateLimiter {
	return &loginRateLimiter{
		attempts: make(map[string]*attemptRecord),
	}
}

func (l *loginRateLimiter) checkAllowed(ip string) (bool, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.attempts[ip]
	if !ok {
		return true, 0
	}
	now := time.Now().Unix()
	if rec.lockedTo > now {
		return false, rec.lockedTo - now
	}
	return true, 0
}

func (l *loginRateLimiter) recordFail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.attempts[ip]
	if !ok {
		rec = &attemptRecord{}
		l.attempts[ip] = rec
	}
	rec.fails++
	if rec.fails >= 5 {
		rec.lockedTo = time.Now().Add(10 * time.Minute).Unix()
		rec.fails = 0
	}
}

func (l *loginRateLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, ip)
}

func getRequestClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peerIP := net.ParseIP(strings.Trim(host, "[]"))

	// Strictly trust proxy headers ONLY from local loopback (127.0.0.1 / ::1) reverse proxies (Nginx/Apache).
	// Prefer X-Real-IP (overwritten by local proxy from $remote_addr), else rightmost non-loopback X-Forwarded-For hop
	// so external clients cannot spoof X-Forwarded-For to bypass login rate limits or poison admin anti-lockout IP.
	if peerIP != nil && peerIP.IsLoopback() {
		if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
			if parsed := net.ParseIP(xrip); parsed != nil {
				return parsed.String()
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				cand := strings.TrimSpace(parts[i])
				if parsed := net.ParseIP(cand); parsed != nil && !parsed.IsLoopback() {
					return parsed.String()
				}
			}
		}
	}
	if peerIP != nil {
		return peerIP.String()
	}
	return host
}

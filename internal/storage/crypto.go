package storage

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const pbkdf2Iterations = 210000

// pbkdf2SHA256 implements RFC 2898 PBKDF2-HMAC-SHA256 using pure Go stdlib.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)

		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}

// HashPassword generates a salted PBKDF2-HMAC-SHA256 slow password hash: pbkdf2$210000$<salt_hex>$<dk_hex>.
func HashPassword(pw string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	dk := pbkdf2SHA256([]byte(pw), salt, pbkdf2Iterations, 32)
	return fmt.Sprintf("pbkdf2$%d$%s$%s", pbkdf2Iterations, hex.EncodeToString(salt), hex.EncodeToString(dk))
}

func legacyHashPassword(pw string) string {
	sum := sha256.Sum256([]byte("tl_panel_salt_v1:" + pw))
	return hex.EncodeToString(sum[:])
}

// VerifyPassword checks password against PBKDF2 or legacy SHA-256 hash in constant time.
// Returns (valid, needsUpgradeToPBKDF2).
func VerifyPassword(pw, storedHash string) (bool, bool) {
	if storedHash == "" || pw == "" {
		return false, false
	}
	if strings.HasPrefix(storedHash, "pbkdf2$") {
		parts := strings.Split(storedHash, "$")
		if len(parts) != 4 {
			return false, false
		}
		iter, err := strconv.Atoi(parts[1])
		if err != nil || iter < 10000 || iter > 2000000 {
			return false, false
		}
		salt, err := hex.DecodeString(parts[2])
		if err != nil || len(salt) < 8 {
			return false, false
		}
		expectedDK, err := hex.DecodeString(parts[3])
		if err != nil || len(expectedDK) < 16 {
			return false, false
		}
		actualDK := pbkdf2SHA256([]byte(pw), salt, iter, len(expectedDK))
		return hmac.Equal(actualDK, expectedDK), false
	}

	// Backward-compatible verification for v2.0/v2.1 legacy SHA-256 hashes -> triggers transparent upgrade
	leg := legacyHashPassword(pw)
	if hmac.Equal([]byte(leg), []byte(storedHash)) {
		return true, true
	}
	return false, false
}

// ValidateSafeLogPath prevents root arbitrary file read by restricting custom log paths
// to legitimate log files and blocking system/panel credential paths & directory traversal.
func ValidateSafeLogPath(rawPath string) error {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return nil
	}
	if strings.Contains(p, "..") || strings.ContainsRune(p, 0) {
		return errors.New("安全拦截：日志路径禁止包含 '..' 目录穿越符")
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	lower := strings.ToLower(clean)

	// Block sensitive OS and panel credential files explicitly
	forbiddenPrefixes := []string{
		"/etc/", "/root/.ssh", "/proc/", "/sys/", "/dev/", "/boot/",
		"/www/server/panel/data", "/www/server/panel/config",
		"c:/windows", "c:/users/default",
	}
	for _, bad := range forbiddenPrefixes {
		if strings.HasPrefix(lower, bad) {
			return fmt.Errorf("安全沙箱拦截：禁止将系统敏感路径 (%s) 配置为网站日志文件", bad)
		}
	}

	if !strings.HasSuffix(lower, ".log") && !strings.Contains(lower, ".log.") && !strings.HasSuffix(lower, "_log") {
		return errors.New("安全沙箱拦截：监控日志文件必须以 .log 或 _log 结尾")
	}

	if runtime.GOOS == "linux" {
		allowedLinuxRoots := []string{
			"/www/wwwlogs/",
			"/var/log/",
			"/opt/",
			"/usr/local/nginx/logs/",
			"/usr/local/openresty/nginx/logs/",
			"/data/wwwlogs/",
			"/home/",
			"/tmp/",
		}
		allowed := false
		for _, root := range allowedLinuxRoots {
			if strings.HasPrefix(clean, root) {
				allowed = true
				break
			}
		}
		if !allowed {
			return errors.New("安全沙箱拦截：日志路径必须位于 /www/wwwlogs/、/var/log/、/opt/ 或标准站点日志目录内")
		}
		// Resolve symlink if file exists to block symlink -> /etc/shadow attacks
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			resSlash := strings.ToLower(filepath.ToSlash(resolved))
			for _, bad := range forbiddenPrefixes {
				if strings.HasPrefix(resSlash, bad) {
					return errors.New("安全沙箱拦截：检测到软链接指向系统敏感文件，已拒绝")
				}
			}
		}
	}
	return nil
}

// EnsureSelfSignedTLS generates a 10-year ECDSA P-256 self-signed TLS certificate & 0600 private key
// inside <dataDir>/tls/ so the panel can enable encrypted HTTPS with 1 click and zero external OpenSSL dependency.
func EnsureSelfSignedTLS(dataDir string) (certPath, keyPath string, err error) {
	tlsDir := filepath.Join(dataDir, "tls")
	if err := os.MkdirAll(tlsDir, 0700); err != nil {
		return "", "", err
	}
	certPath = filepath.Join(tlsDir, "trace_selfsigned.crt")
	keyPath = filepath.Join(tlsDir, "trace_selfsigned.key")

	if fi1, err1 := os.Stat(certPath); err1 == nil && fi1.Size() > 100 {
		if fi2, err2 := os.Stat(keyPath); err2 == nil && fi2.Size() > 100 {
			_ = os.Chmod(keyPath, 0600)
			return certPath, keyPath, nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNum, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		serialNum = big.NewInt(time.Now().UnixNano())
	}

	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && !ipNet.IP.IsLoopback() {
				ips = append(ips, ipNet.IP)
			}
		}
	}

	tmpl := x509.Certificate{
		SerialNumber: serialNum,
		Subject: pkix.Name{
			Organization: []string{"Trace Security Panel"},
			CommonName:   "Trace Panel Self-Signed HTTPS",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "trace.local"},
		IPAddresses:           ips,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}

	certOut, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return "", "", err
	}
	_ = pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	_ = certOut.Close()

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return "", "", err
	}
	_ = pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	_ = keyOut.Close()
	_ = os.Chmod(keyPath, 0600)

	return certPath, keyPath, nil
}

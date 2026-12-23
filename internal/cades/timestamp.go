package cades

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"syscall"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// Authentication modes of a time-stamp service.
const (
	// AuthBasic is HTTP basic authentication, used when a user is given.
	AuthBasic = "basic"
	// AuthKamuSM is the "identity" header Kamu SM's service wants: the user is
	// the customer number and the digest is sent encrypted under the password.
	AuthKamuSM = "kamusm"
	// AuthNone sends no credentials.
	AuthNone = "none"
)

const maxRedirects = 3

// HTTPTimestamper asks an RFC 3161 time-stamp service over HTTP.
//
// The service address comes from the portal, so the default client refuses
// addresses that are not public (loopback, private, link-local) after the name
// is resolved, checks every redirect the same way, and does not use a proxy.
// The token is accepted only when it carries the nonce that was sent, the
// time-stamp authority's certificate, a signature that verifies, and a
// certificate that allows time stamping and was valid at the stamp time. The
// certificate's chain to a trusted root and its revocation are not checked
// here; the portal does that when it reads the signature.
type HTTPTimestamper struct {
	URL      string
	User     string
	Password string
	// Auth is AuthBasic, AuthKamuSM or AuthNone. Empty means AuthBasic when a
	// user is given and AuthNone otherwise.
	Auth string
	// AllowPrivateAddresses lets the default client reach non-public addresses;
	// meant for testing a service on this computer or inside a closed network.
	AllowPrivateAddresses bool
	// Client replaces the default client, and with it the address checks.
	Client *http.Client
}

func (t HTTPTimestamper) Timestamp(signature []byte) ([]byte, error) {
	digest := sha256.Sum256(signature)

	nonce, err := randomNonce()
	if err != nil {
		return nil, err
	}

	query, err := timestamp.CreateRequest(bytes.NewReader(signature), &timestamp.RequestOptions{Hash: crypto.SHA256, Certificates: true, Nonce: nonce})
	if err != nil {
		return nil, err
	}

	request, err := http.NewRequest(http.MethodPost, t.URL, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}

	if request.URL.Scheme != "http" && request.URL.Scheme != "https" {
		return nil, errors.New("zaman damgası adresi http ya da https olmalı")
	}

	request.Header.Set("Content-Type", "application/timestamp-query")

	if err := t.authenticate(request, digest[:]); err != nil {
		return nil, err
	}

	client := t.Client
	if client == nil {
		client = safeClient(t.AllowPrivateAddresses)
	}

	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("zaman damgası hizmeti isteği reddetti (%d)", response.StatusCode)
	}

	parsed, err := timestamp.ParseResponse(body)
	if err != nil {
		return nil, fmt.Errorf("zaman damgası yanıtı okunamadı: %w", err)
	}

	if parsed.HashAlgorithm != crypto.SHA256 || !bytes.Equal(parsed.HashedMessage, digest[:]) {
		return nil, errors.New("zaman damgası bu imzaya ait değil")
	}

	if parsed.Nonce == nil || parsed.Nonce.Cmp(nonce) != 0 {
		return nil, errors.New("zaman damgası yanıtı gönderilen tek kullanımlık sayıyı (nonce) taşımıyor")
	}

	if err := checkAuthority(parsed); err != nil {
		return nil, err
	}

	return parsed.RawToken, nil
}

func (t HTTPTimestamper) authenticate(request *http.Request, digest []byte) error {
	mode := t.Auth
	if mode == "" {
		mode = AuthNone
		if t.User != "" {
			mode = AuthBasic
		}
	}

	switch mode {
	case AuthNone:
		return nil
	case AuthBasic:
		request.SetBasicAuth(t.User, t.Password)

		return nil
	case AuthKamuSM:
		identity, err := kamuSMIdentity(t.User, t.Password, digest)
		if err != nil {
			return err
		}

		request.Header.Set("User-Agent", "UEKAE TSS Client")
		request.Header.Set("identity", identity)

		return nil
	}

	return fmt.Errorf("zaman damgası kimlik doğrulaması tanınmıyor: %s", mode)
}

// checkAuthority makes sure the token's own signature verifies and that the
// signer is a certificate meant for time stamping that was valid at the stamp
// time. Without the certificate in the token the signature cannot be checked,
// so such a token is refused.
func checkAuthority(parsed *timestamp.Timestamp) error {
	token, err := pkcs7.Parse(parsed.RawToken)
	if err != nil {
		return fmt.Errorf("zaman damgası belirteci okunamadı: %w", err)
	}

	if len(token.Certificates) == 0 {
		return errors.New("zaman damgası belirteci damga sunucusu sertifikasını taşımıyor; imzası denetlenemez")
	}

	if err := token.Verify(); err != nil {
		return fmt.Errorf("zaman damgası belirtecinin imzası doğrulanamadı: %w", err)
	}

	signer := token.GetOnlySigner()
	if signer == nil {
		return errors.New("zaman damgası belirtecinde tek imzalayan sertifika bulunamadı")
	}

	timeStamping := false
	for _, usage := range signer.ExtKeyUsage {
		if usage == x509.ExtKeyUsageTimeStamping {
			timeStamping = true
		}
	}

	if !timeStamping {
		return errors.New("damga sunucusu sertifikası zaman damgası için (timeStamping) düzenlenmemiş")
	}

	if parsed.Time.Before(signer.NotBefore) || parsed.Time.After(signer.NotAfter) {
		return errors.New("damga sunucusu sertifikası damga anında geçerli değil")
	}

	return nil
}

func randomNonce() (*big.Int, error) {
	buffer := make([]byte, 8)
	if _, err := rand.Read(buffer); err != nil {
		return nil, err
	}

	buffer[0] &= 0x7f

	// Never zero.
	return new(big.Int).Add(new(big.Int).SetBytes(buffer), big.NewInt(1)), nil
}

// safeClient is the client for an address a portal handed out.
func safeClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}

			if !allowPrivate && !publicAddress(net.ParseIP(host)) {
				return errors.New("zaman damgası adresi genel bir adres değil; bağlanılmadı")
			}

			return nil
		},
	}

	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext, Proxy: nil, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return errors.New("zaman damgası hizmeti çok fazla yönlendirdi")
			}

			return checkScheme(request.URL)
		},
	}
}

func checkScheme(address *url.URL) error {
	if address.Scheme != "http" && address.Scheme != "https" {
		return errors.New("yönlendirme http ya da https değil")
	}

	return nil
}

func publicAddress(ip net.IP) bool {
	if ip == nil {
		return false
	}

	if v4 := ip.To4(); v4 != nil {
		ip = v4

		// Carrier-grade NAT (100.64.0.0/10) and "this network" (0.0.0.0/8).
		if v4[0] == 100 && v4[1]&0xc0 == 64 || v4[0] == 0 {
			return false
		}
	}

	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified())
}

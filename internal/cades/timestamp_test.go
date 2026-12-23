package cades

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bahricanli/eyazisma-imza/internal/testpki"
)

var signatureValue = []byte("imza değeri")

func stamper(service *httptest.Server) HTTPTimestamper {
	return HTTPTimestamper{URL: service.URL, User: "1234", Password: "gizli", AllowPrivateAddresses: true}
}

func TestTimestampWithMatchingNonceIsAccepted(t *testing.T) {
	if _, err := stamper(testpki.TimestampService(t, "1234", "gizli")).Timestamp(signatureValue); err != nil {
		t.Fatalf("geçerli zaman damgası reddedildi: %v", err)
	}
}

func TestTimestampWithoutOrWithAnotherNonceIsRefused(t *testing.T) {
	for name, behavior := range map[string]testpki.TimestampBehavior{
		"nonce yok":   {DropNonce: true},
		"başka nonce": {WrongNonce: true},
	} {
		service := testpki.TimestampServiceWith(t, "1234", "gizli", behavior)

		_, err := stamper(service).Timestamp(signatureValue)
		if err == nil || !strings.Contains(err.Error(), "nonce") {
			t.Fatalf("%s: beklenen hata gelmedi: %v", name, err)
		}
	}
}

func TestTimestampWithoutTheAuthorityCertificateIsRefused(t *testing.T) {
	service := testpki.TimestampServiceWith(t, "1234", "gizli", testpki.TimestampBehavior{OmitCertificate: true})

	if _, err := stamper(service).Timestamp(signatureValue); err == nil {
		t.Fatal("sertifikasız belirteç kabul edildi; imzası denetlenemez")
	}
}

func TestTimestampFromACertificateNotForTimeStampingIsRefused(t *testing.T) {
	service := testpki.TimestampServiceWith(t, "1234", "gizli", testpki.TimestampBehavior{NoTimeStampingUsage: true})

	_, err := stamper(service).Timestamp(signatureValue)
	if err == nil || !strings.Contains(err.Error(), "timeStamping") {
		t.Fatalf("zaman damgası kullanımı olmayan sertifika kabul edildi: %v", err)
	}
}

func TestDefaultClientRefusesAPrivateAddress(t *testing.T) {
	service := testpki.TimestampService(t, "1234", "gizli")

	_, err := HTTPTimestamper{URL: service.URL, User: "1234", Password: "gizli"}.Timestamp(signatureValue)
	if err == nil || !strings.Contains(err.Error(), "genel bir adres değil") {
		t.Fatalf("yerel adrese bağlanıldı: %v", err)
	}
}

func TestRedirectsAreLimitedAndMustStayOnHTTP(t *testing.T) {
	client := safeClient(false)

	ftp, _ := http.NewRequest(http.MethodGet, "ftp://tsa.example/", nil)
	if err := client.CheckRedirect(ftp, nil); err == nil {
		t.Fatal("http olmayan yönlendirme kabul edildi")
	}

	web, _ := http.NewRequest(http.MethodGet, "https://tsa.example/", nil)
	if err := client.CheckRedirect(web, make([]*http.Request, maxRedirects+1)); err == nil {
		t.Fatal("çok fazla yönlendirme kabul edildi")
	}

	if err := client.CheckRedirect(web, make([]*http.Request, 1)); err != nil {
		t.Fatalf("makul yönlendirme reddedildi: %v", err)
	}
}

func TestOnlyPublicAddressesPass(t *testing.T) {
	for address, want := range map[string]bool{
		"8.8.8.8": true, "93.184.216.34": true, "2606:4700:4700::1111": true,
		"127.0.0.1": false, "10.1.2.3": false, "192.168.0.82": false, "172.16.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "::1": false,
		"fe80::1": false, "fd00::1": false, "224.0.0.1": false, "::ffff:127.0.0.1": false,
	} {
		if got := publicAddress(net.ParseIP(address)); got != want {
			t.Errorf("%s: public=%v, beklenen %v", address, got, want)
		}
	}
}

func TestKamuSMIdentityMatchesThePHPLibrary(t *testing.T) {
	digest := sha256Of("abc")
	salt, iv := sequence(0, 16), sequence(16, 32)

	got, err := kamuSMIdentityWith("1234567", "gizli", digest, salt, iv)
	if err != nil {
		t.Fatal(err)
	}

	// Produced by the PHP library's KamuSmKimlik with the same salt and IV.
	if want := "305e020312d6870410000102030405060708090a0b0c0d0e0f0201640410101112131415161718191a1b1c1d1e1f0430cd9eae835963f586392da2b79c282a89cd64570237c09f368cc7e48b2f875157b0d95a6292a64db81efcea9139015852"; got != want {
		t.Fatalf("başlık PHP kütüphanesininkiyle aynı değil:\n%s\n%s", got, want)
	}

	if _, err := hex.DecodeString(got); err != nil {
		t.Fatal(err)
	}
}

func TestKamuSMUserMustBeANumber(t *testing.T) {
	if _, err := kamuSMIdentity("ahmet", "gizli", sha256Of("x")); err == nil {
		t.Fatal("rakam olmayan müşteri numarası kabul edildi")
	}
}

func TestKamuSMTimestampSendsTheIdentityHeader(t *testing.T) {
	service := testpki.TimestampServiceWith(t, "", "", testpki.TimestampBehavior{WantIdentity: true})

	timestamper := HTTPTimestamper{URL: service.URL, User: "1234567", Password: "gizli", Auth: AuthKamuSM, AllowPrivateAddresses: true}
	if _, err := timestamper.Timestamp(signatureValue); err != nil {
		t.Fatalf("Kamu SM kimliğiyle damga alınamadı: %v", err)
	}
}

func sequence(from, to int) []byte {
	out := make([]byte, 0, to-from)
	for i := from; i < to; i++ {
		out = append(out, byte(i))
	}

	return out
}

func sha256Of(text string) []byte {
	sum := sha256.Sum256([]byte(text))

	return sum[:]
}

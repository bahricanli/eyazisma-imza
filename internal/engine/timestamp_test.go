package engine

import (
	"strings"
	"testing"

	"github.com/bahricanli/eyazisma-imza/internal/cades"
	"github.com/bahricanli/eyazisma-imza/internal/testpki"
)

func TestTimestampAuthIsPickedFromTheAddress(t *testing.T) {
	for name, tc := range map[string]struct {
		timestamp Timestamp
		want      string
	}{
		"portal söylediyse o":   {Timestamp{URL: "http://x.test", User: "1", Auth: cades.AuthNone}, cades.AuthNone},
		"Kamu SM adresi":        {Timestamp{URL: "http://tzd.kamusm.gov.tr", User: "123", Password: "p"}, cades.AuthKamuSM},
		"kullanıcı varsa basic": {Timestamp{URL: "http://timestamp.turktrust.com.tr", User: "1", Password: "p"}, cades.AuthBasic},
		"kullanıcı yoksa yok":   {Timestamp{URL: "http://tsa.test"}, cades.AuthNone},
	} {
		if got := authOf(&tc.timestamp); got != tc.want {
			t.Errorf("%s: %s, beklenen %s", name, got, tc.want)
		}
	}
}

// The address comes from the portal: by default a service on this computer is not reached.
func TestSigningWithATimestampOnAPrivateAddressIsRefusedByDefault(t *testing.T) {
	service := testpki.TimestampService(t, "1234", "gizli")
	certificate, key := testpki.Certificate(t, "Ayşe Yılmaz", false)
	opened := &Key{Certificate: certificate, Signer: key, Close: func() {}}
	timestamp := &Timestamp{URL: service.URL, User: "1234", Password: "gizli"}

	if _, _, err := (Native{}).Sign([]byte("içerik"), opened, ProfileT, timestamp); err == nil || !strings.Contains(err.Error(), "genel bir adres değil") {
		t.Fatalf("yerel zaman damgası adresine varsayılan olarak gidildi: %v", err)
	}

	if _, reached, err := (Native{AllowPrivateTimestamp: true}).Sign([]byte("içerik"), opened, ProfileT, timestamp); err != nil || reached != ProfileT {
		t.Fatalf("izin verilince zaman damgalı imza atılamadı: %v", err)
	}
}

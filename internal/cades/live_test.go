package cades

import (
	"os"
	"testing"
)

// Opt-in: asks a real time-stamp service. Set EYP_TSA_URL (and EYP_TSA_KULLANICI,
// EYP_TSA_PAROLA, EYP_TSA_KIMLIK = basic | kamusm | yok when it wants credentials).
// Only a digest of random-looking text leaves this computer; nothing is written.
func TestLiveTimestampService(t *testing.T) {
	url := os.Getenv("EYP_TSA_URL")
	if url == "" {
		t.Skip("EYP_TSA_URL verilmedi; canlı zaman damgası testi atlandı")
	}

	auth := map[string]string{"basic": AuthBasic, "kamusm": AuthKamuSM, "yok": AuthNone, "": ""}[os.Getenv("EYP_TSA_KIMLIK")]

	stamper := HTTPTimestamper{URL: url, User: os.Getenv("EYP_TSA_KULLANICI"), Password: os.Getenv("EYP_TSA_PAROLA"), Auth: auth}
	if _, err := stamper.Timestamp([]byte("canlı sınama " + t.Name())); err != nil {
		t.Fatalf("canlı hizmet damga vermedi ya da damga denetimden geçmedi: %v", err)
	}
}

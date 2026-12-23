package cades

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The same key, certificate, content and signing time go into the PHP library
// (tests/Fixtures/ortak-bes), which produced beklenen-bes.der. RSA PKCS#1 v1.5 is
// deterministic, so the bridge has to produce the very same bytes. When the two
// drift apart, one of them no longer builds the signature the other expects.
func TestBESIsByteForByteTheSameAsThePHPLibrary(t *testing.T) {
	dir := filepath.Join("testdata", "ortak-bes")
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}

		return data
	}

	block, _ := pem.Decode(read("sertifika.pem"))
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	keyBlock, _ := pem.Decode(read("anahtar.pem"))
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	signature, err := Sign(read("icerik.txt"), certificate, parsed.(crypto.Signer), Options{Time: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}

	if want := read("beklenen-bes.der"); !bytes.Equal(signature, want) {
		t.Fatalf("köprünün BES imzası PHP kütüphanesininkiyle aynı değil (%d bayt, beklenen %d)", len(signature), len(want))
	}
}

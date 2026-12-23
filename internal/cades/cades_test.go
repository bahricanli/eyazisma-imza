package cades

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/bahricanli/eyazisma-imza/internal/testpki"
	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

var content = []byte(`<?xml version="1.0" encoding="UTF-8"?><PaketOzeti Id="4F9E2E9B-F4E6-4428-8F99-2E0A0D1D42D9"/>`)

// The signatures are read back and verified with another CMS implementation.
func TestSignatureVerifiesAndBindsTheCertificate(t *testing.T) {
	for name, elliptical := range map[string]bool{"RSA": false, "ECDSA": true} {
		t.Run(name, func(t *testing.T) {
			certificate, key := testpki.Certificate(t, "Ayşe Yılmaz", elliptical)

			signature, err := Sign(content, certificate, key, Options{})
			if err != nil {
				t.Fatal(err)
			}

			parsed, err := pkcs7.Parse(signature)
			if err != nil {
				t.Fatalf("imza çözümlenemedi: %v", err)
			}

			if err := parsed.Verify(); err != nil {
				t.Fatalf("imza doğrulanamadı: %v", err)
			}

			if !bytes.Equal(parsed.Content, content) {
				t.Fatal("imza içeriği kendi içinde taşımıyor")
			}

			if signer := parsed.GetOnlySigner(); signer == nil || !signer.Equal(certificate) {
				t.Fatal("imzalayan sertifika imzada yok")
			}

			// CAdES-BES: the signing-certificate-v2 attribute carries the hash of the signer's certificate.
			var binding signingCertificateV2
			if err := parsed.UnmarshalSignedAttribute(oidSigningCertificateV2, &binding); err != nil {
				t.Fatalf("signing-certificate-v2 özniteliği yok: %v", err)
			}

			digest := sha256.Sum256(certificate.Raw)
			if len(binding.Certificates) != 1 || !bytes.Equal(binding.Certificates[0].Hash, digest[:]) || binding.Certificates[0].IssuerSerial.SerialNumber.Cmp(certificate.SerialNumber) != 0 {
				t.Fatal("signing-certificate-v2 imzalayan sertifikayı göstermiyor")
			}

			if len(parsed.Signers[0].UnauthenticatedAttributes) != 0 {
				t.Fatal("zaman damgası istenmediği hâlde imzasız öznitelik var")
			}
		})
	}
}

// The identifier İmzager writes in its own signatures, not plain rsaEncryption.
func TestRsaSignatureNamesItsHash(t *testing.T) {
	certificate, key := testpki.Certificate(t, "Ayşe Yılmaz", false)

	signature, err := Sign(content, certificate, key, Options{})
	if err != nil {
		t.Fatal(err)
	}

	withHash, err := asn1.Marshal(oidSHA256WithRSA)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(signature, withHash) {
		t.Fatal("imza algoritması sha256WithRSAEncryption değil")
	}
}

func TestSignedAttributesAreInDerOrder(t *testing.T) {
	certificate, key := testpki.Certificate(t, "Ayşe Yılmaz", false)

	contentDigest := sha256.Sum256(content)
	attributes, err := signedAttributes(contentDigest[:], certificate, Options{}.Time, nil)
	if err != nil {
		t.Fatal(err)
	}

	var previous []byte
	rest := attributes

	for len(rest) > 0 {
		var raw asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			t.Fatal(err)
		}

		if previous != nil && bytes.Compare(previous, raw.FullBytes) >= 0 {
			t.Fatal("imzalı öznitelikler DER sırasında değil")
		}

		previous = raw.FullBytes
	}

	_ = key
}

func TestTimestampIsOverTheSignatureValue(t *testing.T) {
	certificate, key := testpki.Certificate(t, "Ayşe Yılmaz", false)
	service := testpki.TimestampService(t, "1234", "gizli")

	signature, err := Sign(content, certificate, key, Options{Timestamper: HTTPTimestamper{URL: service.URL, User: "1234", Password: "gizli", AllowPrivateAddresses: true}})
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := pkcs7.Parse(signature)
	if err != nil {
		t.Fatal(err)
	}

	if err := parsed.Verify(); err != nil {
		t.Fatalf("zaman damgalı imza doğrulanamadı: %v", err)
	}

	unsigned := parsed.Signers[0].UnauthenticatedAttributes
	if len(unsigned) != 1 || !unsigned[0].Type.Equal(oidSignatureTimeStamp) {
		t.Fatalf("imza zaman damgası özniteliği yok: %v", unsigned)
	}

	token, err := timestamp.Parse(unsigned[0].Value.Bytes)
	if err != nil {
		t.Fatalf("zaman damgası çözümlenemedi: %v", err)
	}

	digest := sha256.Sum256(parsed.Signers[0].EncryptedDigest)
	if !bytes.Equal(token.HashedMessage, digest[:]) {
		t.Fatal("zaman damgası imza değerinin üzerine alınmamış")
	}
}

func TestSignatureIsNotReturnedWithoutTheTimestamp(t *testing.T) {
	certificate, key := testpki.Certificate(t, "Ayşe Yılmaz", false)
	service := testpki.TimestampService(t, "1234", "gizli")

	if _, err := Sign(content, certificate, key, Options{Timestamper: HTTPTimestamper{URL: service.URL, User: "1234", Password: "yanlis", AllowPrivateAddresses: true}}); err == nil {
		t.Fatal("zaman damgası reddedildiği hâlde imza döndü")
	}

	if _, err := Sign(content, certificate, key, Options{Timestamper: wrongTimestamper{}}); err == nil {
		t.Fatal("hatalı zaman damgası kabul edildi")
	}
}

type wrongTimestamper struct{}

func (wrongTimestamper) Timestamp([]byte) ([]byte, error) { return nil, errors.New("hata") }

func TestDigestSignatureIsDetached(t *testing.T) {
	certificate, key := testpki.Certificate(t, "Ayşe Yılmaz", false)
	digest := sha256.Sum256(content)

	signature, err := SignDigest(digest[:], certificate, key, Options{})
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := pkcs7.Parse(signature)
	if err != nil {
		t.Fatalf("imza çözümlenemedi: %v", err)
	}

	if len(parsed.Content) != 0 {
		t.Fatal("ayrık imza içeriği taşıyor")
	}

	parsed.Content = content
	if err := parsed.Verify(); err != nil {
		t.Fatalf("ayrık imza doğrulanamadı: %v", err)
	}

	if _, err := SignDigest(digest[:16], certificate, key, Options{}); err == nil {
		t.Fatal("SHA-256 olmayan özet imzalandı")
	}
}

func TestPolicyIsASignedAttributeAndTheSignatureStillVerifies(t *testing.T) {
	certificate, key := testpki.Certificate(t, "Ayşe Yılmaz", false)
	digest := sha256.Sum256([]byte("ilke belgesi"))
	policy := &Policy{OID: asn1.ObjectIdentifier{2, 16, 792, 1, 61, 0, 1, 5070, 3, 3, 1}, Digest: digest[:], URI: "http://ilke.example/p4.der"}

	signature, err := Sign(content, certificate, key, Options{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := pkcs7.Parse(signature)
	if err != nil || parsed.Verify() != nil {
		t.Fatalf("ilkeli imza doğrulanamadı: %v", err)
	}

	found := false

	for _, attribute := range parsed.Signers[0].AuthenticatedAttributes {
		if attribute.Type.Equal(oidSignaturePolicy) {
			found = bytes.Contains(attribute.Value.Bytes, digest[:]) && bytes.Contains(attribute.Value.Bytes, []byte("http://ilke.example/p4.der"))
		}
	}

	if !found {
		t.Fatal("imza ilkesi imzalı öznitelik olarak yok ya da özet/adres eksik")
	}
}

func TestPolicyWithAWrongDigestLengthIsRefused(t *testing.T) {
	certificate, key := testpki.Certificate(t, "Ayşe Yılmaz", false)

	if _, err := Sign(content, certificate, key, Options{Policy: &Policy{OID: asn1.ObjectIdentifier{2, 16, 792, 1, 61, 0, 1, 5070, 3, 3, 1}, Digest: []byte{1, 2, 3}}}); err == nil {
		t.Fatal("kısa ilke özeti kabul edildi")
	}
}

func TestNoPolicyAttributeWithoutAPolicy(t *testing.T) {
	certificate, key := testpki.Certificate(t, "Ayşe Yılmaz", false)

	signature, err := Sign(content, certificate, key, Options{})
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(signature, mustMarshal(oidSignaturePolicy)) {
		t.Fatal("ilke verilmediği hâlde ilke özniteliği eklendi")
	}
}

// Same input as the PHP library's ImzaPolitikasi::der(); the encodings must match byte for byte.
func TestPolicyEncodingMatchesThePHPLibrary(t *testing.T) {
	digest := sha256.Sum256([]byte("ilke belgesi"))
	der, err := Policy{OID: asn1.ObjectIdentifier{2, 16, 792, 1, 61, 0, 1, 5070, 3, 3, 1}, Digest: digest[:], URI: "http://ilke.example/p4.der"}.der()
	if err != nil {
		t.Fatal(err)
	}

	if got, want := hex.EncodeToString(der), "306c060c608618013d0001a74e030301302f300b060960864801650304020104209f42900e53eddf59ceae330c67b3a87f1a924ea5eb081b58f2127a5b79f21477302b3029060b2a864886f70d0109100501161a687474703a2f2f696c6b652e6578616d706c652f70342e646572"; got != want {
		t.Fatalf("ilke kodlaması PHP ile aynı değil:\n%s\n%s", got, want)
	}
}

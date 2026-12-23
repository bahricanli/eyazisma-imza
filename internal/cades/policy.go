package cades

import (
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"regexp"
)

// Policy is the signature policy a signature follows (CAdES-EPES). The bridge
// does not carry any policy's digest of its own: the official digest of a
// policy document must be checked against a source and handed in by the
// caller, so a digest copied from a sample is never signed by mistake.
type Policy struct {
	// OID identifies the policy.
	OID asn1.ObjectIdentifier
	// Digest is the SHA-256 digest of the policy document.
	Digest []byte
	// URI says where the policy document is published; optional, ASCII only.
	URI string
}

var asciiOnly = regexp.MustCompile(`^[\x20-\x7E]+$`)

// der encodes SignaturePolicyId (RFC 5126 section 5.8.1).
func (p Policy) der() ([]byte, error) {
	if len(p.OID) < 2 {
		return nil, errors.New("cades: imza ilkesi OID'i boş")
	}

	if len(p.Digest) != sha256.Size {
		return nil, errors.New("cades: imza ilkesi özeti SHA-256 (32 bayt) olmalı")
	}

	hash, err := asn1.Marshal(struct {
		Algorithm asn1.RawValue
		Value     []byte
	}{Algorithm: asn1.RawValue{FullBytes: mustMarshal(struct{ OID asn1.ObjectIdentifier }{oidSHA256})}, Value: p.Digest})
	if err != nil {
		return nil, err
	}

	parts := [][]byte{mustMarshal(p.OID), hash}

	if p.URI != "" {
		if !asciiOnly.MatchString(p.URI) {
			return nil, errors.New("cades: imza ilkesi adresi yalnız ASCII karakter içerebilir")
		}

		qualifier, err := asn1.Marshal(struct {
			ID  asn1.ObjectIdentifier
			URI string `asn1:"ia5"`
		}{oidSPQuriQualifier, p.URI})
		if err != nil {
			return nil, err
		}

		parts = append(parts, mustMarshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: qualifier}))
	}

	var body []byte
	for _, part := range parts {
		body = append(body, part...)
	}

	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
}

func mustMarshal(value any) []byte {
	der, err := asn1.Marshal(value)
	if err != nil {
		panic(err)
	}

	return der
}

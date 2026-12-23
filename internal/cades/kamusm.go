package cades

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
)

const kamuSMIterations = 100

// kamuSMRequest is the structure behind Kamu SM's "identity" header:
//
//	ESYAReqEx ::= SEQUENCE {
//	    userid INTEGER, salt OCTET STRING, iterationCount INTEGER,
//	    iv OCTET STRING, encryptedMessageImprint OCTET STRING }
type kamuSMRequest struct {
	UserID                  *big.Int
	Salt                    []byte
	IterationCount          int
	IV                      []byte
	EncryptedMessageImprint []byte
}

// kamuSMIdentity builds the header value: the key is PBKDF2-HMAC-SHA256 (100
// rounds, 32 bytes) of the password; the digest being stamped is encrypted with
// AES-256-CBC under it. The structure is DER encoded and written in hexadecimal.
func kamuSMIdentity(user, password string, digest []byte) (string, error) {
	salt := make([]byte, 16)
	iv := make([]byte, 16)

	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	if _, err := rand.Read(iv); err != nil {
		return "", err
	}

	return kamuSMIdentityWith(user, password, digest, salt, iv)
}

func kamuSMIdentityWith(user, password string, digest, salt, iv []byte) (string, error) {
	userID, ok := new(big.Int).SetString(user, 10)
	if !ok || user == "" || userID.Sign() < 0 {
		return "", errors.New("Kamu SM zaman damgasında kullanıcı, müşteri numarasıdır ve yalnız rakamdan oluşur")
	}

	key, err := pbkdf2.Key(sha256.New, password, salt, kamuSMIterations, 32)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	padding := aes.BlockSize - len(digest)%aes.BlockSize
	padded := append(append([]byte{}, digest...), make([]byte, padding)...)
	for i := len(digest); i < len(padded); i++ {
		padded[i] = byte(padding)
	}

	encrypted := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, padded)

	der, err := asn1.Marshal(kamuSMRequest{UserID: userID, Salt: salt, IterationCount: kamuSMIterations, IV: iv, EncryptedMessageImprint: encrypted})
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(der), nil
}

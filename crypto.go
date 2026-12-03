// Copyright (c) 2026, Janoš Guljaš <janos@resenje.org>
// All rights reserved.

package sajberpank

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	// HPKEInfoV1 is the immutable RFC 9180 §5.1 domain-separation context string.
	HPKEInfoV1 = "sajberpank.rs/hpke/dek-wrap/v1"

	// DEKSize is the required byte length of symmetric data encryption keys (AES-256).
	DEKSize = 32
)

// HPKEKEM represents a post-quantum hybrid HPKE Key Encapsulation Mechanism.
type HPKEKEM struct{ v string }

// String returns the protocol enum name of the KEM.
func (k HPKEKEM) String() string { return k.v }

// IsZero reports whether the KEM is unset.
func (k HPKEKEM) IsZero() bool { return k.v == "" }

// MarshalText implements encoding.TextMarshaler.
func (k HPKEKEM) MarshalText() ([]byte, error) { return []byte(k.v), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (k *HPKEKEM) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		k.v = ""
		return nil
	}
	s := string(b)
	switch s {
	case HPKEKEMMLKEM768X25519.v, HPKEKEMMLKEM1024P384.v:
		k.v = s
		return nil
	default:
		return fmt.Errorf("unsupported HPKE KEM %q", s)
	}
}

// Supported post-quantum hybrid HPKE KEMs.
var (
	HPKEKEMMLKEM768X25519 = HPKEKEM{"HPKE_KEM_MLKEM768_X25519"}
	HPKEKEMMLKEM1024P384  = HPKEKEM{"HPKE_KEM_MLKEM1024_P384"}
)

// HPKEKDF represents an HPKE Key Derivation Function.
type HPKEKDF struct{ v string }

// String returns the protocol enum name of the KDF.
func (k HPKEKDF) String() string { return k.v }

// IsZero reports whether the KDF is unset.
func (k HPKEKDF) IsZero() bool { return k.v == "" }

// MarshalText implements encoding.TextMarshaler.
func (k HPKEKDF) MarshalText() ([]byte, error) { return []byte(k.v), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (k *HPKEKDF) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		k.v = ""
		return nil
	}
	s := string(b)
	switch s {
	case HPKEKDFHKDFSHA256.v, HPKEKDFHKDFSHA384.v, HPKEKDFHKDFSHA512.v:
		k.v = s
		return nil
	default:
		return fmt.Errorf("unsupported HPKE KDF %q", s)
	}
}

// Supported HPKE KDFs.
var (
	HPKEKDFHKDFSHA256 = HPKEKDF{"HPKE_KDF_HKDF_SHA256"}
	HPKEKDFHKDFSHA384 = HPKEKDF{"HPKE_KDF_HKDF_SHA384"}
	HPKEKDFHKDFSHA512 = HPKEKDF{"HPKE_KDF_HKDF_SHA512"}
)

// HPKEAEAD represents a 256-bit HPKE Authenticated Encryption with Associated Data algorithm.
type HPKEAEAD struct{ v string }

// String returns the protocol enum name of the AEAD.
func (a HPKEAEAD) String() string { return a.v }

// IsZero reports whether the AEAD is unset.
func (a HPKEAEAD) IsZero() bool { return a.v == "" }

// MarshalText implements encoding.TextMarshaler.
func (a HPKEAEAD) MarshalText() ([]byte, error) { return []byte(a.v), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (a *HPKEAEAD) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		a.v = ""
		return nil
	}
	s := string(b)
	switch s {
	case HPKEAEADChaCha20Poly1305.v, HPKEAEADAES256GCM.v:
		a.v = s
		return nil
	default:
		return fmt.Errorf("unsupported HPKE AEAD %q", s)
	}
}

// Supported 256-bit HPKE AEADs.
var (
	HPKEAEADChaCha20Poly1305 = HPKEAEAD{"HPKE_AEAD_CHACHA20_POLY1305"}
	HPKEAEADAES256GCM        = HPKEAEAD{"HPKE_AEAD_AES_256_GCM"}
)

// DefaultPayloadInfo returns the standard RFC 9180 §5.1 info parameter used for HPKE key wrapping.
func DefaultPayloadInfo() []byte {
	return []byte(HPKEInfoV1)
}

// buildAAD constructs canonical, length-prefixed Additional Authenticated Data
// matching metron-interface's crypto.BuildAAD encoding.
func buildAAD(parts ...string) []byte {
	total := 0
	for _, p := range parts {
		total += 4 + len(p)
	}
	buf := make([]byte, total)
	off := 0
	for _, p := range parts {
		binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(p)))
		off += 4
		copy(buf[off:], p)
		off += len(p)
	}
	return buf
}

// Decrypt decrypts the EncryptedPayload using AES-256-GCM with the provided 32-byte symmetric key
// and non-empty authenticated additional data (AAD).
func (p *EncryptedPayload) Decrypt(key []byte, aad []byte) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("nil encrypted payload")
	}
	if len(key) != DEKSize {
		return nil, fmt.Errorf("invalid key length %d, expected %d", len(key), DEKSize)
	}
	if len(aad) == 0 {
		return nil, fmt.Errorf("aad must not be empty")
	}

	nonceBytes, err := base64.StdEncoding.DecodeString(p.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}

	ciphertextBytes, err := base64.StdEncoding.DecodeString(p.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes gcm: %w", err)
	}

	if len(nonceBytes) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid nonce size: %d, expected %d", len(nonceBytes), gcm.NonceSize())
	}

	plaintext, err := gcm.Open(nil, nonceBytes, ciphertextBytes, aad)
	if err != nil {
		return nil, fmt.Errorf("aes gcm open: %w", err)
	}

	return plaintext, nil
}

type decryptConfig struct {
	kdf     hpke.KDF
	aead    hpke.AEAD
	hasKDF  bool
	hasAEAD bool
	info    []byte
}

func applyDecryptOptions(k *KeyEnvelope, opts []DecryptOption) (decryptConfig, error) {
	cfg := decryptConfig{
		kdf:  hpke.HKDFSHA256(),
		aead: hpke.ChaCha20Poly1305(),
		info: DefaultPayloadInfo(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt.apply(&cfg)
		}
	}
	if err := validateKDF(cfg.kdf); err != nil {
		return decryptConfig{}, err
	}
	if err := validateAEAD(cfg.aead); err != nil {
		return decryptConfig{}, err
	}
	if k != nil {
		if !k.KDF.IsZero() {
			envKDF, err := resolveKDF(k.KDF)
			if err != nil {
				return decryptConfig{}, err
			}
			if cfg.hasKDF && envKDF.ID() != cfg.kdf.ID() {
				return decryptConfig{}, fmt.Errorf("envelope KDF %q (0x%04x) does not match configured KDF 0x%04x", k.KDF.String(), envKDF.ID(), cfg.kdf.ID())
			}
			cfg.kdf = envKDF
		}
		if !k.AEAD.IsZero() {
			envAEAD, err := resolveAEAD(k.AEAD)
			if err != nil {
				return decryptConfig{}, err
			}
			if cfg.hasAEAD && envAEAD.ID() != cfg.aead.ID() {
				return decryptConfig{}, fmt.Errorf("envelope AEAD %q (0x%04x) does not match configured AEAD 0x%04x", k.AEAD.String(), envAEAD.ID(), cfg.aead.ID())
			}
			cfg.aead = envAEAD
		}
	}
	return cfg, nil
}

// DecryptOption configures optional parameters for HPKE decryption.
type DecryptOption interface {
	apply(*decryptConfig)
}

type decryptOptionFunc func(*decryptConfig)

func (f decryptOptionFunc) apply(c *decryptConfig) {
	f(c)
}

// WithSuite configures custom KDF and AEAD algorithms for HPKE decryption.
func WithSuite(kdf hpke.KDF, aead hpke.AEAD) DecryptOption {
	return decryptOptionFunc(func(c *decryptConfig) {
		if kdf != nil {
			c.kdf = kdf
			c.hasKDF = true
		}
		if aead != nil {
			c.aead = aead
			c.hasAEAD = true
		}
	})
}

// WithInfo sets application-specific context information (info parameter) for HPKE decryption.
func WithInfo(info []byte) DecryptOption {
	return decryptOptionFunc(func(c *decryptConfig) {
		c.info = info
	})
}

// DecryptKey decrypts the KeyEnvelope using RFC 9180 HPKE and the recipient private key,
// verifying expectedKeyID and returning the 32-byte symmetric key.
func (k *KeyEnvelope) DecryptKey(priv hpke.PrivateKey, expectedKeyID string, opts ...DecryptOption) ([]byte, error) {
	if k == nil {
		return nil, fmt.Errorf("nil key envelope")
	}
	if priv == nil {
		return nil, fmt.Errorf("nil private key")
	}
	if err := validateKEM(priv.KEM()); err != nil {
		return nil, err
	}
	if expectedKeyID == "" {
		return nil, fmt.Errorf("expected key ID must not be empty")
	}
	if k.KeyID != expectedKeyID {
		return nil, fmt.Errorf("key ID mismatch: envelope=%q expected=%q", k.KeyID, expectedKeyID)
	}
	if !k.KEM.IsZero() {
		envKEM, err := resolveKEM(k.KEM)
		if err != nil {
			return nil, err
		}
		if envKEM.ID() != priv.KEM().ID() {
			return nil, fmt.Errorf("envelope KEM %q (0x%04x) does not match private key KEM 0x%04x", k.KEM.String(), envKEM.ID(), priv.KEM().ID())
		}
	}

	encBytes, err := base64.StdEncoding.DecodeString(k.EncapsulatedKey)
	if err != nil {
		return nil, fmt.Errorf("decode encapsulated key: %w", err)
	}

	ciphertextBytes, err := base64.StdEncoding.DecodeString(k.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	cfg, err := applyDecryptOptions(k, opts)
	if err != nil {
		return nil, err
	}
	if len(cfg.info) == 0 {
		return nil, fmt.Errorf("HPKE info must not be empty")
	}

	recipient, err := hpke.NewRecipient(encBytes, priv, cfg.kdf, cfg.aead, cfg.info)
	if err != nil {
		return nil, fmt.Errorf("setup recipient: %w", err)
	}

	aad := buildAAD("key", expectedKeyID)
	symmetricKey, err := recipient.Open(aad, ciphertextBytes)
	if err != nil {
		return nil, fmt.Errorf("open key envelope: %w", err)
	}
	if len(symmetricKey) != DEKSize {
		clear(symmetricKey)
		return nil, fmt.Errorf("invalid unwrapped DEK length %d, expected %d", len(symmetricKey), DEKSize)
	}

	return symmetricKey, nil
}

// Decrypt decrypts the keyword payload using the recipient private key and optional HPKE cipher suite parameters.
func (kw *EncryptedKeyword) Decrypt(priv hpke.PrivateKey, opts ...DecryptOption) (string, error) {
	if kw == nil {
		return "", fmt.Errorf("nil encrypted keyword")
	}
	symKey, err := kw.KeyEnvelope.DecryptKey(priv, kw.KeyEnvelope.KeyID, opts...)
	if err != nil {
		return "", fmt.Errorf("decrypt keyword symmetric key: %w", err)
	}
	defer clear(symKey)

	plain, err := kw.Payload.Decrypt(symKey, buildAAD("keyword"))
	if err != nil {
		return "", fmt.Errorf("decrypt keyword payload: %w", err)
	}
	return string(plain), nil
}

// newKeyEnvelope encrypts a 32-byte symmetric key using the recipient's MLKEM768_X25519 public key (RFC 9180 HPKE).
func newKeyEnvelope(pubBytes []byte, keyID string, symmetricKey []byte) (*KeyEnvelope, error) {
	return newKeyEnvelopeWithSuite(pubBytes, keyID, symmetricKey, hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), DefaultPayloadInfo())
}

// newKeyEnvelopeWithSuite encrypts a 32-byte symmetric key with a specific HPKE cipher suite.
func newKeyEnvelopeWithSuite(pubBytes []byte, keyID string, symmetricKey []byte, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info []byte) (*KeyEnvelope, error) {
	if keyID == "" {
		return nil, fmt.Errorf("key ID must not be empty")
	}
	if len(info) == 0 {
		return nil, fmt.Errorf("HPKE info must not be empty")
	}
	if len(symmetricKey) != DEKSize {
		return nil, fmt.Errorf("invalid symmetric key length %d, expected %d", len(symmetricKey), DEKSize)
	}
	pub, err := kem.NewPublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("new public key: %w", err)
	}
	return newKeyEnvelopeWithPublicKey(pub, keyID, symmetricKey, kem, kdf, aead, info)
}

func newKeyEnvelopeWithPublicKey(pub hpke.PublicKey, keyID string, symmetricKey []byte, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info []byte) (*KeyEnvelope, error) {
	if keyID == "" {
		return nil, fmt.Errorf("key ID must not be empty")
	}
	if len(info) == 0 {
		return nil, fmt.Errorf("HPKE info must not be empty")
	}
	if len(symmetricKey) != DEKSize {
		return nil, fmt.Errorf("invalid symmetric key length %d, expected %d", len(symmetricKey), DEKSize)
	}
	encap, sender, err := hpke.NewSender(pub, kdf, aead, info)
	if err != nil {
		return nil, fmt.Errorf("new sender: %w", err)
	}
	ct, err := sender.Seal(buildAAD("key", keyID), symmetricKey)
	if err != nil {
		return nil, fmt.Errorf("seal key: %w", err)
	}
	return &KeyEnvelope{
		KeyID:           keyID,
		EncapsulatedKey: base64.StdEncoding.EncodeToString(encap),
		Ciphertext:      base64.StdEncoding.EncodeToString(ct),
		KEM:             kemName(kem),
		KDF:             kdfName(kdf),
		AEAD:            aeadName(aead),
	}, nil
}

func kemName(kem hpke.KEM) HPKEKEM {
	if kem == nil {
		return HPKEKEM{}
	}
	switch kem.ID() {
	case hpke.MLKEM768X25519().ID():
		return HPKEKEMMLKEM768X25519
	case hpke.MLKEM1024P384().ID():
		return HPKEKEMMLKEM1024P384
	default:
		return HPKEKEM{}
	}
}

func kdfName(kdf hpke.KDF) HPKEKDF {
	if kdf == nil {
		return HPKEKDF{}
	}
	switch kdf.ID() {
	case hpke.HKDFSHA256().ID():
		return HPKEKDFHKDFSHA256
	case hpke.HKDFSHA384().ID():
		return HPKEKDFHKDFSHA384
	case hpke.HKDFSHA512().ID():
		return HPKEKDFHKDFSHA512
	default:
		return HPKEKDF{}
	}
}

func aeadName(aead hpke.AEAD) HPKEAEAD {
	if aead == nil {
		return HPKEAEAD{}
	}
	switch aead.ID() {
	case hpke.ChaCha20Poly1305().ID():
		return HPKEAEADChaCha20Poly1305
	case hpke.AES256GCM().ID():
		return HPKEAEADAES256GCM
	default:
		return HPKEAEAD{}
	}
}

func validateKEM(kem hpke.KEM) error {
	if kem == nil {
		return fmt.Errorf("nil HPKE KEM")
	}
	if kemName(kem).IsZero() {
		return fmt.Errorf("unsupported HPKE KEM id 0x%04x", kem.ID())
	}
	return nil
}

func validateKDF(kdf hpke.KDF) error {
	if kdf == nil {
		return fmt.Errorf("nil HPKE KDF")
	}
	if kdfName(kdf).IsZero() {
		return fmt.Errorf("unsupported HPKE KDF id 0x%04x", kdf.ID())
	}
	return nil
}

func validateAEAD(aead hpke.AEAD) error {
	if aead == nil {
		return fmt.Errorf("nil HPKE AEAD")
	}
	if aeadName(aead).IsZero() {
		return fmt.Errorf("unsupported HPKE AEAD id 0x%04x", aead.ID())
	}
	return nil
}

// Keyring maps key IDs to their corresponding HPKE private keys for multi-key decryption.
type Keyring map[string]hpke.PrivateKey

func (k Keyring) keyFor(ek *KeyEnvelope) (hpke.PrivateKey, error) {
	if ek == nil {
		return nil, fmt.Errorf("nil key envelope")
	}
	if ek.KeyID == "" {
		return nil, fmt.Errorf("empty key ID in key envelope")
	}
	priv, ok := k[ek.KeyID]
	if !ok {
		return nil, fmt.Errorf("key %q not found in keyring", ek.KeyID)
	}
	return priv, nil
}

// Decrypt decrypts a KeyEnvelope using the matching key ID from the keyring with optional cipher suite parameters.
func (k Keyring) Decrypt(ek *KeyEnvelope, opts ...DecryptOption) ([]byte, error) {
	priv, err := k.keyFor(ek)
	if err != nil {
		return nil, err
	}
	return ek.DecryptKey(priv, ek.KeyID, opts...)
}

// DecryptKeyword decrypts an EncryptedKeyword using the matching key ID from the keyring.
func (k Keyring) DecryptKeyword(kw *EncryptedKeyword, opts ...DecryptOption) (string, error) {
	if kw == nil {
		return "", fmt.Errorf("nil encrypted keyword")
	}
	priv, err := k.keyFor(&kw.KeyEnvelope)
	if err != nil {
		return "", fmt.Errorf("decrypt keyword symmetric key: %w", err)
	}
	return kw.Decrypt(priv, opts...)
}

// DecryptText decrypts r.EncryptedText using the matching key ID from the keyring.
func (k Keyring) DecryptText(r *SearchResult, opts ...DecryptOption) (string, error) {
	if r == nil || r.EncryptedText == nil {
		return "", nil
	}
	priv, err := k.keyFor(r.KeyEnvelope)
	if err != nil {
		return "", fmt.Errorf("decrypt symmetric key for result %q: %w", r.ID, err)
	}
	return r.DecryptText(priv, opts...)
}

// DecryptFields decrypts r.EncryptedFields using the matching key ID from the keyring.
func (k Keyring) DecryptFields(r *SearchResult, opts ...DecryptOption) (map[string]string, error) {
	if r == nil || len(r.EncryptedFields) == 0 {
		return nil, nil
	}
	priv, err := k.keyFor(r.KeyEnvelope)
	if err != nil {
		return nil, fmt.Errorf("decrypt symmetric key for result %q: %w", r.ID, err)
	}
	return r.DecryptFields(priv, opts...)
}

// DecryptReferences decrypts r.EncryptedReferences using the matching key ID from the keyring.
func (k Keyring) DecryptReferences(r *SearchResult, opts ...DecryptOption) ([]string, error) {
	if r == nil || len(r.EncryptedReferences) == 0 {
		return nil, nil
	}
	priv, err := k.keyFor(r.KeyEnvelope)
	if err != nil {
		return nil, fmt.Errorf("decrypt symmetric key for result %q: %w", r.ID, err)
	}
	return r.DecryptReferences(priv, opts...)
}

// DecryptKeywords decrypts each keyword in r.EncryptedKeywords using its individual KeyEnvelope key ID from the keyring.
func (k Keyring) DecryptKeywords(r *SearchResult, opts ...DecryptOption) ([]string, error) {
	if r == nil || len(r.EncryptedKeywords) == 0 {
		return nil, nil
	}
	kws := make([]string, 0, len(r.EncryptedKeywords))
	for i := range r.EncryptedKeywords {
		kw, err := k.DecryptKeyword(&r.EncryptedKeywords[i], opts...)
		if err != nil {
			return nil, fmt.Errorf("decrypt keyword %d: %w", i, err)
		}
		kws = append(kws, kw)
	}
	return kws, nil
}

// GenerateKey generates a post-quantum hybrid ML-KEM-768/X25519 private key and its raw public key bytes.
func GenerateKey() (hpke.PrivateKey, []byte, error) {
	return GenerateMLKEM768X25519Key()
}

// GenerateMLKEM768X25519Key generates a post-quantum hybrid ML-KEM-768/X25519 key and its public key bytes.
func GenerateMLKEM768X25519Key() (hpke.PrivateKey, []byte, error) {
	kem := hpke.MLKEM768X25519()
	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey().Bytes(), nil
}

// GenerateMLKEM1024P384Key generates a CNSA 2.0 post-quantum hybrid ML-KEM-1024/P-384 key and its public key bytes.
func GenerateMLKEM1024P384Key() (hpke.PrivateKey, []byte, error) {
	kem := hpke.MLKEM1024P384()
	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey().Bytes(), nil
}

func resolveKEM(kem HPKEKEM) (hpke.KEM, error) {
	s := strings.ToUpper(strings.TrimSpace(kem.v))
	switch s {
	case "HPKE_KEM_MLKEM768_X25519", "MLKEM768_X25519", "MLKEM768X25519":
		return hpke.MLKEM768X25519(), nil
	case "HPKE_KEM_MLKEM1024_P384", "MLKEM1024_P384", "MLKEM1024P384":
		return hpke.MLKEM1024P384(), nil
	default:
		return nil, fmt.Errorf("unsupported KEM %q", kem.v)
	}
}

func resolveKDF(kdf HPKEKDF) (hpke.KDF, error) {
	s := strings.ToUpper(strings.TrimSpace(kdf.v))
	switch s {
	case "HPKE_KDF_HKDF_SHA256", "HKDF_SHA256", "SHA256":
		return hpke.HKDFSHA256(), nil
	case "HPKE_KDF_HKDF_SHA384", "HKDF_SHA384", "SHA384":
		return hpke.HKDFSHA384(), nil
	case "HPKE_KDF_HKDF_SHA512", "HKDF_SHA512", "SHA512":
		return hpke.HKDFSHA512(), nil
	default:
		return nil, fmt.Errorf("unsupported KDF %q", kdf.v)
	}
}

func resolveAEAD(aead HPKEAEAD) (hpke.AEAD, error) {
	s := strings.ToUpper(strings.TrimSpace(aead.v))
	switch s {
	case "HPKE_AEAD_CHACHA20_POLY1305", "CHACHA20_POLY1305", "CHACHA20POLY1305":
		return hpke.ChaCha20Poly1305(), nil
	case "HPKE_AEAD_AES_256_GCM", "AES_256_GCM", "AES256GCM":
		return hpke.AES256GCM(), nil
	default:
		return nil, fmt.Errorf("unsupported AEAD %q", aead.v)
	}
}

func resolveSuite(kemEnum HPKEKEM, kdfEnum HPKEKDF, aeadEnum HPKEAEAD) (hpke.KEM, hpke.KDF, hpke.AEAD, error) {
	kem, err := resolveKEM(kemEnum)
	if err != nil {
		return nil, nil, nil, err
	}
	kdf, err := resolveKDF(kdfEnum)
	if err != nil {
		return nil, nil, nil, err
	}
	aead, err := resolveAEAD(aeadEnum)
	if err != nil {
		return nil, nil, nil, err
	}
	return kem, kdf, aead, nil
}

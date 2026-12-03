// Copyright (c) 2026, Janoš Guljaš <janos@resenje.org>
// All rights reserved.

package sajberpank

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// defaultKEM returns the default post-quantum hybrid KEM used by the SDK when KEM is unset.
func defaultKEM() HPKEKEM { return HPKEKEM{kemMLKEM768X25519} }

// defaultKDF returns the default HPKE KDF used by the SDK when KDF is unset.
func defaultKDF() HPKEKDF { return HPKEKDF{kdfHKDFSHA256} }

// defaultAEAD returns the default HPKE AEAD used by the SDK when AEAD is unset.
func defaultAEAD() HPKEAEAD { return HPKEAEAD{aeadChaCha20Poly1305} }

// KeysService handles registration and retrieval of HPKE public encryption keys.
type KeysService service

// AddKeyOptions contains parameters for uploading a public key.
type AddKeyOptions struct {
	Name      string
	PublicKey []byte
	KEM       HPKEKEM
	KDF       HPKEKDF
	AEAD      HPKEAEAD
}

// Key represents a stored public key configuration.
type Key struct {
	Name      string
	PublicKey string
	KEM       HPKEKEM
	KDF       HPKEKDF
	AEAD      HPKEAEAD
	CreatedAt time.Time
}

// PublicKeyBytes decodes the base64-encoded public key to raw bytes.
func (k *Key) PublicKeyBytes() ([]byte, error) {
	if k == nil {
		return nil, fmt.Errorf("nil key")
	}
	return base64.StdEncoding.DecodeString(k.PublicKey)
}

type keyResponseBody struct {
	Name      string    `json:"name"`
	PublicKey string    `json:"public_key"`
	KEM       HPKEKEM   `json:"kem"`
	KDF       HPKEKDF   `json:"kdf"`
	AEAD      HPKEAEAD  `json:"aead"`
	CreatedAt time.Time `json:"created_at"`
}

type addKeyRequestBody struct {
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	KEM       HPKEKEM  `json:"kem,omitzero"`
	KDF       HPKEKDF  `json:"kdf,omitzero"`
	AEAD      HPKEAEAD `json:"aead,omitzero"`
}

type listKeysResponseBody struct {
	Keys []keyResponseBody `json:"keys"`
}

func toKey(body keyResponseBody) Key {
	return Key(body)
}

// Add uploads a new public key after validating its cipher suite and raw key bytes locally.
func (s *KeysService) Add(ctx context.Context, o AddKeyOptions) (*Key, error) {
	name := strings.TrimSpace(o.Name)
	if name == "" {
		return nil, ErrInvalidKeyName
	}

	kemEnum := o.KEM
	if kemEnum.IsZero() {
		kemEnum = defaultKEM()
	}
	kdfEnum := o.KDF
	if kdfEnum.IsZero() {
		kdfEnum = defaultKDF()
	}
	aeadEnum := o.AEAD
	if aeadEnum.IsZero() {
		aeadEnum = defaultAEAD()
	}

	kem, _, _, err := resolveSuite(kemEnum, kdfEnum, aeadEnum)
	if err != nil {
		return nil, err
	}
	if len(o.PublicKey) == 0 {
		return nil, fmt.Errorf("public key is required")
	}
	if _, err := kem.NewPublicKey(o.PublicKey); err != nil {
		return nil, fmt.Errorf("invalid public key for %s: %w", kemEnum.String(), err)
	}

	body := addKeyRequestBody{
		Name:      name,
		PublicKey: base64.StdEncoding.EncodeToString(o.PublicKey),
		KEM:       kemEnum,
		KDF:       kdfEnum,
		AEAD:      aeadEnum,
	}

	var respBody keyResponseBody
	if err := s.client.request(ctx, http.MethodPost, "/v1/search/keys", body, &respBody); err != nil {
		return nil, err
	}
	key := toKey(respBody)
	return &key, nil
}

// Get retrieves metadata of a public key by name.
func (s *KeysService) Get(ctx context.Context, name string) (*Key, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, ErrInvalidKeyName
	}
	path := fmt.Sprintf("/v1/search/keys/%s", url.PathEscape(name))
	var respBody keyResponseBody
	if err := s.client.request(ctx, http.MethodGet, path, nil, &respBody); err != nil {
		return nil, err
	}
	key := toKey(respBody)
	return &key, nil
}

// List returns all stored public keys for the current authenticated account.
func (s *KeysService) List(ctx context.Context) ([]Key, error) {
	var respBody listKeysResponseBody
	if err := s.client.request(ctx, http.MethodGet, "/v1/search/keys", nil, &respBody); err != nil {
		return nil, err
	}
	keys := make([]Key, len(respBody.Keys))
	for i, k := range respBody.Keys {
		keys[i] = toKey(k)
	}
	return keys, nil
}

// Delete removes a stored public key by name.
func (s *KeysService) Delete(ctx context.Context, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return ErrInvalidKeyName
	}
	path := fmt.Sprintf("/v1/search/keys/%s", url.PathEscape(name))
	return s.client.request(ctx, http.MethodDelete, path, nil, nil)
}

// RotateOptions contains parameters for rotating from an old key to a new key.
type RotateOptions struct {
	// OldKeyName is the registered name of the key to migrate away from.
	OldKeyName string
	// NewKeyName is the registered name of the key to migrate to.
	// This key must already be registered with Search.Keys.Add before calling Rotate.
	NewKeyName string
	// OldPrivateKey is the recipient private key for OldKeyName, used strictly locally
	// to decrypt the wrapped symmetric key for each point. It is never transmitted to the server.
	OldPrivateKey hpke.PrivateKey
	// NewPublicKey is the caller-held raw public key bytes for NewKeyName.
	// Rotate verifies that the server-registered key matches this public key and seals
	// wrapped DEKs directly to NewPublicKey so a compromised server cannot substitute its own key.
	NewPublicKey []byte
	// ProgressCallback is an optional hook invoked after each batch with the running total of migrated items.
	ProgressCallback func(migratedCount int)
}

// RotateResult contains the outcome of a key rotation operation.
type RotateResult struct {
	// UpdatedCount is the total number of document and keyword key envelopes re-encrypted.
	UpdatedCount int
}

type rotateKeysEntryBody struct {
	ID          string          `json:"id"`
	KeyEnvelope keyEnvelopeBody `json:"key_envelope"`
}

type rotateKeysRequestBody struct {
	OldKeyName string                `json:"old_key_name,omitempty"`
	NewKeyName string                `json:"new_key_name,omitempty"`
	SessionID  string                `json:"session_id,omitempty"`
	Entries    []rotateKeysEntryBody `json:"entries,omitempty"`
}

type rotateKeysResponseBody struct {
	SessionID    string                `json:"session_id,omitempty"`
	Entries      []rotateKeysEntryBody `json:"entries,omitempty"`
	Done         bool                  `json:"done"`
	UpdatedCount int                   `json:"updated_count"`
}

// Rotate migrates all documents and keywords encrypted with OldKeyName to NewKeyName.
//
// Key Rotation Workflow:
//  1. Generate a new HPKE key pair locally (e.g. via GenerateKey or GenerateMLKEM1024P384Key).
//  2. Register the new public key using Search.Keys.Add with NewKeyName.
//  3. Add the new private key to your application's Keyring alongside OldPrivateKey
//     so that live searches during migration can decrypt both old and new items.
//  4. Call Rotate with OldKeyName, NewKeyName, OldPrivateKey, and NewPublicKey.
//  5. Once Rotate completes, safely delete the old key using Search.Keys.Delete.
//
// Security & Operation Guarantees:
//   - Zero-Knowledge Security: OldPrivateKey is executed strictly in memory on the client
//     machine to decrypt data encryption keys. It is never sent to the server, and DEKs are
//     re-wrapped directly to the caller's verified local NewPublicKey.
//   - Forward Scope (HNDL): Rotate re-wraps existing DEKs rather than re-encrypting document
//     payloads. It protects against future compromise of OldPrivateKey, not previously harvested
//     ciphertexts if OldPrivateKey was already compromised.
//   - Zero Downtime: Document text, vectors, and metadata fields are untouched.
//     Only 32-byte key envelopes are re-encrypted in streaming atomic batches.
//   - Resumable & Idempotent: If interrupted by a network issue, re-running Rotate with the
//     same parameters safely resumes from the remaining unmigrated envelopes.
func (s *KeysService) Rotate(ctx context.Context, o RotateOptions) (*RotateResult, error) {
	oldKeyName := strings.TrimSpace(o.OldKeyName)
	if oldKeyName == "" {
		return nil, ErrInvalidKeyName
	}
	newKeyName := strings.TrimSpace(o.NewKeyName)
	if newKeyName == "" {
		return nil, ErrInvalidKeyName
	}
	if oldKeyName == newKeyName {
		return nil, fmt.Errorf("new key name %q must differ from old key name", newKeyName)
	}
	if o.OldPrivateKey == nil {
		return nil, fmt.Errorf("old private key is required")
	}
	if err := validateKEM(o.OldPrivateKey.KEM()); err != nil {
		return nil, fmt.Errorf("invalid old private key: %w", err)
	}
	if len(o.NewPublicKey) == 0 {
		return nil, fmt.Errorf("new public key is required")
	}

	newKey, err := s.Get(ctx, newKeyName)
	if err != nil {
		return nil, fmt.Errorf("get new key %q: %w", newKeyName, err)
	}
	serverPubBytes, err := newKey.PublicKeyBytes()
	if err != nil {
		return nil, fmt.Errorf("decode server public key %q: %w", newKeyName, err)
	}
	if !bytes.Equal(serverPubBytes, o.NewPublicKey) {
		return nil, fmt.Errorf("server public key for %q does not match provided NewPublicKey", newKeyName)
	}

	kem, kdf, aead, err := resolveSuite(newKey.KEM, newKey.KDF, newKey.AEAD)
	if err != nil {
		return nil, fmt.Errorf("resolve cipher suite for new key %q: %w", newKeyName, err)
	}
	newPub, err := kem.NewPublicKey(o.NewPublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse new public key %q: %w", newKeyName, err)
	}
	info := defaultPayloadInfo()

	// 1. Initial request to start rotation session
	reqBody := rotateKeysRequestBody{
		OldKeyName: oldKeyName,
		NewKeyName: newKeyName,
	}
	var respBody rotateKeysResponseBody
	if err := s.client.request(ctx, http.MethodPost, "/v1/search/keys/rotate", reqBody, &respBody); err != nil {
		return nil, err
	}
	if !respBody.Done && respBody.SessionID == "" {
		return nil, fmt.Errorf("key rotation returned empty session ID before completion")
	}

	totalUpdated := respBody.UpdatedCount
	seenIDs := make(map[string]struct{})

	for !respBody.Done {
		items := respBody.Entries
		if len(items) == 0 {
			return nil, fmt.Errorf("key rotation returned empty batch before completion")
		}

		for i, item := range items {
			if item.ID == "" {
				return nil, fmt.Errorf("key rotation entry at index %d has empty id", i)
			}
			if _, seen := seenIDs[item.ID]; seen {
				return nil, fmt.Errorf("duplicate or replayed item ID %q in key rotation batch", item.ID)
			}
			seenIDs[item.ID] = struct{}{}

			ek := KeyEnvelope{
				KeyID:           item.KeyEnvelope.KeyID,
				EncapsulatedKey: item.KeyEnvelope.EncapsulatedKey,
				Ciphertext:      item.KeyEnvelope.Ciphertext,
				KEM:             item.KeyEnvelope.KEM,
				KDF:             item.KeyEnvelope.KDF,
				AEAD:            item.KeyEnvelope.AEAD,
			}
			symKey, err := ek.decryptKey(o.OldPrivateKey, oldKeyName)
			if err != nil {
				return nil, fmt.Errorf("decrypt symmetric key for item %s: %w", item.ID, err)
			}
			newEk, err := newKeyEnvelopeWithPublicKey(newPub, newKeyName, symKey, kem, kdf, aead, info)
			clear(symKey)
			if err != nil {
				return nil, fmt.Errorf("re-encrypt symmetric key for item %s: %w", item.ID, err)
			}
			items[i].KeyEnvelope = keyEnvelopeBody{
				KeyID:           newEk.KeyID,
				EncapsulatedKey: newEk.EncapsulatedKey,
				Ciphertext:      newEk.Ciphertext,
				KEM:             newEk.KEM,
				KDF:             newEk.KDF,
				AEAD:            newEk.AEAD,
			}
		}

		reqBody = rotateKeysRequestBody{
			SessionID: respBody.SessionID,
			Entries:   items,
		}
		respBody = rotateKeysResponseBody{}
		if err := s.client.request(ctx, http.MethodPost, "/v1/search/keys/rotate", reqBody, &respBody); err != nil {
			return nil, err
		}
		if !respBody.Done && respBody.SessionID == "" {
			return nil, fmt.Errorf("key rotation returned empty session ID before completion")
		}

		totalUpdated = respBody.UpdatedCount
		if o.ProgressCallback != nil {
			o.ProgressCallback(totalUpdated)
		}
	}

	return &RotateResult{
		UpdatedCount: totalUpdated,
	}, nil
}

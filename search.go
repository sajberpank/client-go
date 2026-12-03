// Copyright (c) 2026, Janoš Guljaš <janos@resenje.org>
// All rights reserved.

package sajberpank

import (
	"context"
	"crypto/hpke"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// SearchService provides semantic and hybrid search capabilities alongside keys and documents management.
type SearchService struct {
	client *Client

	Keys      *KeysService
	Documents *DocumentsService
}

const (
	decayTypeExponential = "exponential"
	decayTypeLinear      = "linear"
	decayTypeGaussian    = "gaussian"
)

// DecayType represents temporal score decay algorithm.
type DecayType struct{ v string }

// String returns the protocol name of the decay algorithm.
func (d DecayType) String() string { return d.v }

// IsZero reports whether the decay type is unset.
func (d DecayType) IsZero() bool { return d.v == "" }

// MarshalText implements encoding.TextMarshaler.
func (d DecayType) MarshalText() ([]byte, error) { return []byte(d.v), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *DecayType) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		d.v = ""
		return nil
	}
	s := string(b)
	switch s {
	case decayTypeExponential, decayTypeLinear, decayTypeGaussian:
		d.v = s
		return nil
	default:
		return fmt.Errorf("unsupported decay type %q", s)
	}
}

// Supported temporal score decay algorithms.
var (
	DecayTypeExponential = DecayType{decayTypeExponential}
	DecayTypeLinear      = DecayType{decayTypeLinear}
	DecayTypeGaussian    = DecayType{decayTypeGaussian}
)

// TemporalOptions controls temporal scoring for documents with a DocumentTime.
// Temporal score decay is adjusted compared strictly to the document's domain DocumentTime
// (if there is one), and never compared to the system AddTime (ingestion timestamp).
type TemporalOptions struct {
	DecayType    DecayType
	ScaleSeconds float32
	Midpoint     float32
}

// SimilarityDocument specifies a document reference for similarity recommendation.
type SimilarityDocument struct {
	ID       string
	Category string
}

// SimilarityOptions holds positive and negative document examples for similarity search.
type SimilarityOptions struct {
	Positive []SimilarityDocument
	Negative []SimilarityDocument
}

// SearchOptions holds parameters for executing a search query.
type SearchOptions struct {
	Namespace            string
	Categories           []string
	Query                string
	Similarity           *SimilarityOptions
	Limit                int
	OneResultPerDocument bool
	Temporal             *TemporalOptions
}

// EncryptedPayload represents base64-encoded encrypted payload.
type EncryptedPayload struct {
	// Nonce is the base64-encoded initialization vector.
	Nonce string
	// Ciphertext is the base64-encoded encrypted data.
	Ciphertext string
}

// KeyEnvelope represents base64-encoded encapsulated key and encrypted symmetric key.
type KeyEnvelope struct {
	// KeyID is the identifier of the recipient public key used for encapsulation.
	KeyID string
	// EncapsulatedKey is the base64-encoded HPKE encapsulated key.
	EncapsulatedKey string
	// Ciphertext is the base64-encoded encrypted symmetric key.
	Ciphertext string
	// KEM is the HPKE KEM algorithm used to wrap the key.
	KEM HPKEKEM
	// KDF is the HPKE KDF algorithm used to wrap the key.
	KDF HPKEKDF
	// AEAD is the HPKE AEAD algorithm used to wrap the key.
	AEAD HPKEAEAD
}

// EncryptedKeyword represents an encrypted keyword and its encrypted symmetric key envelope.
type EncryptedKeyword struct {
	Payload     EncryptedPayload
	KeyEnvelope KeyEnvelope
}

// SearchResult represents an encrypted matching document returned by search.
type SearchResult struct {
	ID                  string
	Namespace           string
	Category            string
	Score               float32
	Pages               []int32
	AddTime             time.Time
	DocumentTime        *time.Time
	KeyEnvelope         *KeyEnvelope
	EncryptedText       *EncryptedPayload
	EncryptedFields     map[string]EncryptedPayload
	EncryptedKeywords   []EncryptedKeyword
	EncryptedReferences []EncryptedPayload
}

// SearchResponse contains matched document results.
type SearchResponse struct {
	Results []SearchResult
}

type temporalOptionsBody struct {
	DecayType    string  `json:"decay_type"`
	ScaleSeconds float32 `json:"scale_seconds"`
	Midpoint     float32 `json:"midpoint,omitempty"`
}

type similarityDocumentBody struct {
	ID       string `json:"id"`
	Category string `json:"category,omitempty"`
}

type similarityOptionsBody struct {
	Positive []similarityDocumentBody `json:"positive,omitempty"`
	Negative []similarityDocumentBody `json:"negative,omitempty"`
}

type searchQueryRequestBody struct {
	Namespace            string                 `json:"namespace"`
	Categories           []string               `json:"categories,omitempty"`
	Query                string                 `json:"query,omitempty"`
	Similarity           *similarityOptionsBody `json:"similarity,omitempty"`
	Limit                int                    `json:"limit,omitempty"`
	OneResultPerDocument bool                   `json:"one_result_per_document,omitempty"`
	Temporal             *temporalOptionsBody   `json:"temporal,omitempty"`
}

type encryptedPayloadBody struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type keyEnvelopeBody struct {
	KeyID           string   `json:"key_id"`
	EncapsulatedKey string   `json:"encapsulated_key"`
	Ciphertext      string   `json:"ciphertext"`
	KEM             HPKEKEM  `json:"kem,omitzero"`
	KDF             HPKEKDF  `json:"kdf,omitzero"`
	AEAD            HPKEAEAD `json:"aead,omitzero"`
}

type encryptedKeywordBody struct {
	Payload     encryptedPayloadBody `json:"payload"`
	KeyEnvelope *keyEnvelopeBody     `json:"key_envelope,omitempty"`
}

type searchResultBody struct {
	ID                  string                          `json:"id"`
	Namespace           string                          `json:"namespace"`
	Category            string                          `json:"category"`
	Score               float32                         `json:"score"`
	Pages               []int32                         `json:"pages,omitempty"`
	AddTime             time.Time                       `json:"add_time"`
	DocumentTime        *time.Time                      `json:"document_time,omitempty"`
	KeyEnvelope         *keyEnvelopeBody                `json:"key_envelope,omitempty"`
	EncryptedText       *encryptedPayloadBody           `json:"encrypted_text,omitempty"`
	EncryptedFields     map[string]encryptedPayloadBody `json:"encrypted_fields,omitempty"`
	EncryptedKeywords   []encryptedKeywordBody          `json:"encrypted_keywords,omitempty"`
	EncryptedReferences []encryptedPayloadBody          `json:"encrypted_references,omitempty"`
}

type searchResponseBody struct {
	Results []searchResultBody `json:"results"`
}

func toTemporalOptionsBody(t *TemporalOptions) *temporalOptionsBody {
	if t == nil {
		return nil
	}
	return &temporalOptionsBody{
		DecayType:    t.DecayType.String(),
		ScaleSeconds: t.ScaleSeconds,
		Midpoint:     t.Midpoint,
	}
}

func toSimilarityDocumentBodies(docs []SimilarityDocument) []similarityDocumentBody {
	if docs == nil {
		return nil
	}
	bodies := make([]similarityDocumentBody, len(docs))
	for i, d := range docs {
		bodies[i] = similarityDocumentBody(d)
	}
	return bodies
}

func toSimilarityOptionsBody(s *SimilarityOptions) *similarityOptionsBody {
	if s == nil {
		return nil
	}
	return &similarityOptionsBody{
		Positive: toSimilarityDocumentBodies(s.Positive),
		Negative: toSimilarityDocumentBodies(s.Negative),
	}
}

func toEncryptedPayload(body *encryptedPayloadBody) *EncryptedPayload {
	if body == nil {
		return nil
	}
	return &EncryptedPayload{
		Nonce:      body.Nonce,
		Ciphertext: body.Ciphertext,
	}
}

func toKeyEnvelope(body *keyEnvelopeBody) *KeyEnvelope {
	if body == nil {
		return nil
	}
	return &KeyEnvelope{
		KeyID:           body.KeyID,
		EncapsulatedKey: body.EncapsulatedKey,
		Ciphertext:      body.Ciphertext,
		KEM:             body.KEM,
		KDF:             body.KDF,
		AEAD:            body.AEAD,
	}
}

func toEncryptedPayloadMap(bodies map[string]encryptedPayloadBody) map[string]EncryptedPayload {
	if bodies == nil {
		return nil
	}
	m := make(map[string]EncryptedPayload, len(bodies))
	for k, v := range bodies {
		m[k] = EncryptedPayload(v)
	}
	return m
}

func toSearchResult(body searchResultBody) SearchResult {
	var keywords []EncryptedKeyword
	if body.EncryptedKeywords != nil {
		keywords = make([]EncryptedKeyword, len(body.EncryptedKeywords))
		for i, kw := range body.EncryptedKeywords {
			var ke KeyEnvelope
			if kwEnv := toKeyEnvelope(kw.KeyEnvelope); kwEnv != nil {
				ke = *kwEnv
			}
			keywords[i] = EncryptedKeyword{
				Payload: EncryptedPayload{
					Nonce:      kw.Payload.Nonce,
					Ciphertext: kw.Payload.Ciphertext,
				},
				KeyEnvelope: ke,
			}
		}
	}

	var references []EncryptedPayload
	if body.EncryptedReferences != nil {
		references = make([]EncryptedPayload, len(body.EncryptedReferences))
		for i, ref := range body.EncryptedReferences {
			references[i] = EncryptedPayload(ref)
		}
	}

	env := toKeyEnvelope(body.KeyEnvelope)

	return SearchResult{
		ID:                  body.ID,
		Namespace:           body.Namespace,
		Category:            body.Category,
		Score:               body.Score,
		Pages:               body.Pages,
		AddTime:             body.AddTime,
		DocumentTime:        body.DocumentTime,
		KeyEnvelope:         env,
		EncryptedText:       toEncryptedPayload(body.EncryptedText),
		EncryptedFields:     toEncryptedPayloadMap(body.EncryptedFields),
		EncryptedKeywords:   keywords,
		EncryptedReferences: references,
	}
}

func toSearchResponse(body searchResponseBody) *SearchResponse {
	results := make([]SearchResult, len(body.Results))
	for i, r := range body.Results {
		results[i] = toSearchResult(r)
	}

	return &SearchResponse{
		Results: results,
	}
}

func (r *SearchResult) decryptSymmetricKey(priv hpke.PrivateKey, opts ...DecryptOption) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("nil search result")
	}
	if r.KeyEnvelope == nil {
		return nil, fmt.Errorf("missing key envelope for result %q", r.ID)
	}
	symKey, err := r.KeyEnvelope.decryptKey(priv, r.KeyEnvelope.KeyID, opts...)
	if err != nil {
		return nil, fmt.Errorf("decrypt symmetric key: %w", err)
	}
	return symKey, nil
}

func (r *SearchResult) docNamespace() string {
	if r.Category != "" {
		return r.Namespace + ":" + r.Category
	}
	return r.Namespace
}

func (r *SearchResult) decryptTextWithKey(symKey []byte) (string, error) {
	if r.EncryptedText == nil {
		return "", nil
	}
	b, err := r.EncryptedText.decrypt(symKey, buildAAD("text", r.docNamespace(), r.ID))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *SearchResult) decryptReferencesWithKey(symKey []byte) ([]string, error) {
	if len(r.EncryptedReferences) == 0 {
		return nil, nil
	}
	refs := make([]string, 0, len(r.EncryptedReferences))
	for i, encRef := range r.EncryptedReferences {
		b, err := encRef.decrypt(symKey, buildAAD("ref", r.docNamespace(), r.ID, strconv.Itoa(i)))
		if err != nil {
			return nil, fmt.Errorf("decrypt reference %d: %w", i, err)
		}
		refs = append(refs, string(b))
	}
	return refs, nil
}

func (r *SearchResult) decryptFieldsWithKey(symKey []byte) (map[string]string, error) {
	if len(r.EncryptedFields) == 0 {
		return nil, nil
	}
	fields := make(map[string]string, len(r.EncryptedFields))
	for name, encField := range r.EncryptedFields {
		b, err := encField.decrypt(symKey, buildAAD("field", r.docNamespace(), r.ID, name))
		if err != nil {
			return nil, fmt.Errorf("decrypt field %q: %w", name, err)
		}
		fields[name] = string(b)
	}
	return fields, nil
}

func (r *SearchResult) decryptDocumentPayloads(priv hpke.PrivateKey, opts ...DecryptOption) (text string, fields map[string]string, refs []string, err error) {
	if r == nil || (r.EncryptedText == nil && len(r.EncryptedFields) == 0 && len(r.EncryptedReferences) == 0) {
		return "", nil, nil, nil
	}
	symKey, err := r.decryptSymmetricKey(priv, opts...)
	if err != nil {
		return "", nil, nil, err
	}
	defer clear(symKey)

	text, err = r.decryptTextWithKey(symKey)
	if err != nil {
		return "", nil, nil, err
	}
	fields, err = r.decryptFieldsWithKey(symKey)
	if err != nil {
		return "", nil, nil, err
	}
	refs, err = r.decryptReferencesWithKey(symKey)
	if err != nil {
		return "", nil, nil, err
	}
	return text, fields, refs, nil
}

// DecryptedResult holds all client-side decrypted payloads for a SearchResult.
type DecryptedResult struct {
	Text       string
	Fields     map[string]string
	References []string
	Keywords   []string
}

// DecryptAll decrypts the result's text, fields, references, and keywords using priv,
// performing at most one HPKE decapsulation for the document payload envelope.
func (r *SearchResult) DecryptAll(priv hpke.PrivateKey, opts ...DecryptOption) (*DecryptedResult, error) {
	if r == nil {
		return nil, nil
	}
	text, fields, refs, err := r.decryptDocumentPayloads(priv, opts...)
	if err != nil {
		return nil, err
	}
	kws, err := r.DecryptKeywords(priv, opts...)
	if err != nil {
		return nil, err
	}
	return &DecryptedResult{
		Text:       text,
		Fields:     fields,
		References: refs,
		Keywords:   kws,
	}, nil
}

// DecryptText decrypts the EncryptedText payload using the document's KeyEnvelope, recipient private key, and optional HPKE cipher suite parameters.
func (r *SearchResult) DecryptText(priv hpke.PrivateKey, opts ...DecryptOption) (string, error) {
	if r == nil || r.EncryptedText == nil {
		return "", nil
	}
	symKey, err := r.decryptSymmetricKey(priv, opts...)
	if err != nil {
		return "", err
	}
	defer clear(symKey)
	return r.decryptTextWithKey(symKey)
}

// DecryptReferences decrypts all EncryptedReferences payloads using the document's KeyEnvelope, recipient private key, and optional HPKE cipher suite parameters.
func (r *SearchResult) DecryptReferences(priv hpke.PrivateKey, opts ...DecryptOption) ([]string, error) {
	if r == nil || len(r.EncryptedReferences) == 0 {
		return nil, nil
	}
	symKey, err := r.decryptSymmetricKey(priv, opts...)
	if err != nil {
		return nil, err
	}
	defer clear(symKey)
	return r.decryptReferencesWithKey(symKey)
}

// DecryptKeywords decrypts all EncryptedKeywords payloads using the recipient private key and optional HPKE cipher suite parameters.
func (r *SearchResult) DecryptKeywords(priv hpke.PrivateKey, opts ...DecryptOption) ([]string, error) {
	if r == nil || len(r.EncryptedKeywords) == 0 {
		return nil, nil
	}
	kws := make([]string, 0, len(r.EncryptedKeywords))
	for i := range r.EncryptedKeywords {
		kw, err := r.EncryptedKeywords[i].Decrypt(priv, opts...)
		if err != nil {
			return nil, fmt.Errorf("decrypt keyword %d: %w", i, err)
		}
		kws = append(kws, kw)
	}
	return kws, nil
}

// DecryptFields decrypts all EncryptedFields payloads using the document's KeyEnvelope, recipient private key, and optional HPKE cipher suite parameters.
func (r *SearchResult) DecryptFields(priv hpke.PrivateKey, opts ...DecryptOption) (map[string]string, error) {
	if r == nil || len(r.EncryptedFields) == 0 {
		return nil, nil
	}
	symKey, err := r.decryptSymmetricKey(priv, opts...)
	if err != nil {
		return nil, err
	}
	defer clear(symKey)
	return r.decryptFieldsWithKey(symKey)
}

// Query performs hybrid search on the namespace's documents.
func (s *SearchService) Query(ctx context.Context, o SearchOptions) (*SearchResponse, error) {
	namespace := strings.TrimSpace(o.Namespace)
	if namespace == "" {
		return nil, ErrInvalidNamespace
	}

	req := searchQueryRequestBody{
		Namespace:            namespace,
		Categories:           o.Categories,
		Query:                o.Query,
		Similarity:           toSimilarityOptionsBody(o.Similarity),
		Limit:                o.Limit,
		OneResultPerDocument: o.OneResultPerDocument,
		Temporal:             toTemporalOptionsBody(o.Temporal),
	}

	var respBody searchResponseBody
	if err := s.client.request(ctx, http.MethodPost, "/v1/search/query", req, &respBody); err != nil {
		return nil, err
	}
	return toSearchResponse(respBody), nil
}

// Search executes a search query (alias for Query).
func (s *SearchService) Search(ctx context.Context, o SearchOptions) (*SearchResponse, error) {
	return s.Query(ctx, o)
}

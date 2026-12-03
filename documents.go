// Copyright (c) 2026, Janoš Guljaš <janos@resenje.org>
// All rights reserved.

package sajberpank

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DocumentsService manages indexing, status inspection, and deletion of documents.
type DocumentsService service

// Page represents a single page of text within a multi-page document.
type Page struct {
	PageNumber int32
	Text       string
}

// Sentence represents a structured sentence with optional page tracking and citation reference.
type Sentence struct {
	Text            string
	PageNumber      int32
	Reference       string
	ReferenceWeight float32
}

// Section represents a coherent logical unit of a document with optional citation reference.
type Section struct {
	Text            string
	Reference       string
	ReferenceWeight float32
}

// Concrete content types:
type Text string
type Pages []Page
type Sentences []Sentence
type Sections []Section

// Markdown represents Markdown formatted text content with parsing and indexing options.
type Markdown struct {
	// Content contains the raw Markdown formatted text content.
	Content string `json:"content"`
	// WithHeadingBreadcrumbs, if true, constructs hierarchical ancestor heading paths
	// (e.g. "Guide / Auth") as section references. Default is false (uses immediate section title).
	WithHeadingBreadcrumbs bool `json:"with_heading_breadcrumbs,omitempty"`
	// WithFrontmatterFields, if true, parses YAML frontmatter and maps key-values to document metadata fields.
	// Default is false (ignores frontmatter; frontmatter is stripped and not mapped to fields).
	WithFrontmatterFields bool `json:"with_frontmatter_fields,omitempty"`
	// HeadingWeight controls the influence of headings / breadcrumb references on vector blending and ranking.
	// Default is 0.0 (reference is metadata-only, no vector adjustment).
	// Valid values are between 0.0 and 1.0.
	HeadingWeight float32 `json:"heading_weight,omitzero"`
}

// MarkdownDocument is an alias for Markdown.
type MarkdownDocument = Markdown

// UnmarshalJSON implements json.Unmarshaler for Markdown, accepting either a raw JSON string
// or an object with content and options.
func (m *Markdown) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}

	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*m = Markdown{Content: s}
		return nil
	}

	type alias struct {
		Content                string  `json:"content"`
		WithHeadingBreadcrumbs bool    `json:"with_heading_breadcrumbs,omitempty"`
		WithBreadcrumbs        bool    `json:"with_breadcrumbs,omitempty"`
		WithFrontmatterFields  bool    `json:"with_frontmatter_fields,omitempty"`
		HeadingWeight          float32 `json:"heading_weight,omitzero"`
	}
	var a alias
	if err := json.Unmarshal(trimmed, &a); err != nil {
		return err
	}
	if a.WithBreadcrumbs {
		a.WithHeadingBreadcrumbs = true
	}
	*m = Markdown{
		Content:                a.Content,
		WithHeadingBreadcrumbs: a.WithHeadingBreadcrumbs,
		WithFrontmatterFields:  a.WithFrontmatterFields,
		HeadingWeight:          a.HeadingWeight,
	}
	return nil
}

// MarshalJSON implements json.Marshaler for Markdown, serializing as a plain string
// if all options are at defaults (zero/false), or as an object if any option is configured.
func (m Markdown) MarshalJSON() ([]byte, error) {
	if !m.WithHeadingBreadcrumbs && !m.WithFrontmatterFields && m.HeadingWeight == 0 {
		return json.Marshal(m.Content)
	}
	type alias struct {
		Content                string  `json:"content"`
		WithHeadingBreadcrumbs bool    `json:"with_heading_breadcrumbs,omitempty"`
		WithFrontmatterFields  bool    `json:"with_frontmatter_fields,omitempty"`
		HeadingWeight          float32 `json:"heading_weight,omitzero"`
	}
	withBreadcrumbs := m.WithHeadingBreadcrumbs
	return json.Marshal(alias{
		Content:                m.Content,
		WithHeadingBreadcrumbs: withBreadcrumbs,
		WithFrontmatterFields:  m.WithFrontmatterFields,
		HeadingWeight:          m.HeadingWeight,
	})
}

// Content is a type constraint allowing only Text, Markdown, Pages, Sentences, or Sections.
type Content interface {
	Text | Markdown | Pages | Sentences | Sections
}

// FieldValue represents a document metadata field value with an optional search weight.
type FieldValue struct {
	Value string `json:"value"`
	// Weight controls the influence of the field on ranking in search queries.
	// Default is 0.0, which means the field is only used for filtering (retrieval augmentation).
	// The higher the weight, the more influence the field has on ranking.
	// Valid values are between 0.0 and 1.0.
	Weight float32 `json:"weight,omitempty"`
}

// DocumentOptions contains parameters for ingesting a document parameterized by content type.
type DocumentOptions[C Content] struct {
	Namespace       string
	Category        string
	ID              string
	KeyName         string
	Content         C
	DocumentTime    *time.Time
	Fields          map[string]FieldValue
	WithoutKeywords *bool
	Overwrite       *bool
}

// AddDocumentResult contains metadata of the ingested document.
type AddDocumentResult struct {
	ID        string
	Namespace string
	Added     bool
}

// DocumentStatus represents current indexing status and structural metadata of a document.
type DocumentStatus struct {
	Exists       bool
	IsComplete   bool
	ChunkCount   int
	Pages        []int32
	AddTime      time.Time
	DocumentTime *time.Time
}

type pageBody struct {
	PageNumber int32  `json:"page_number"`
	Text       string `json:"text"`
}

type sentenceBody struct {
	Text            string  `json:"text"`
	PageNumber      int32   `json:"page_number,omitempty"`
	Reference       string  `json:"reference,omitempty"`
	ReferenceWeight float32 `json:"reference_weight,omitzero"`
}

type sectionBody struct {
	Text            string  `json:"text"`
	Reference       string  `json:"reference,omitempty"`
	ReferenceWeight float32 `json:"reference_weight,omitzero"`
}

type addDocumentRequestBody struct {
	Namespace       string                `json:"namespace"`
	Category        string                `json:"category"`
	ID              string                `json:"id"`
	KeyName         string                `json:"key_name"`
	Text            string                `json:"text,omitempty"`
	Markdown        any                   `json:"markdown,omitempty"`
	Pages           []pageBody            `json:"pages,omitempty"`
	Sentences       []sentenceBody        `json:"sentences,omitempty"`
	Sections        []sectionBody         `json:"sections,omitempty"`
	DocumentTime    *time.Time            `json:"document_time,omitzero"`
	Fields          map[string]FieldValue `json:"fields,omitempty"`
	WithoutKeywords *bool                 `json:"without_keywords,omitempty"`
	Overwrite       *bool                 `json:"overwrite,omitempty"`
}

type addDocumentResponseBody struct {
	ID        string `json:"id"`
	Namespace string `json:"namespace"`
	Added     bool   `json:"added"`
}

type documentStatusBody struct {
	Exists       bool       `json:"exists"`
	IsComplete   bool       `json:"is_complete"`
	ChunkCount   int        `json:"chunk_count"`
	Pages        []int32    `json:"pages,omitempty"`
	AddTime      time.Time  `json:"add_time,omitzero"`
	DocumentTime *time.Time `json:"document_time,omitempty"`
}

func toPageBodies(pages []Page) []pageBody {
	if pages == nil {
		return nil
	}
	bodies := make([]pageBody, len(pages))
	for i, p := range pages {
		bodies[i] = pageBody(p)
	}
	return bodies
}

func toSentenceBodies(sentences []Sentence) []sentenceBody {
	if sentences == nil {
		return nil
	}
	bodies := make([]sentenceBody, len(sentences))
	for i, s := range sentences {
		bodies[i] = sentenceBody(s)
	}
	return bodies
}

func toSectionBodies(sections []Section) []sectionBody {
	if sections == nil {
		return nil
	}
	bodies := make([]sectionBody, len(sections))
	for i, s := range sections {
		bodies[i] = sectionBody(s)
	}
	return bodies
}

// Add ingests and seals a document under the specified namespace and category.
func (s *DocumentsService) Add[C Content](ctx context.Context, o DocumentOptions[C]) (*AddDocumentResult, error) {
	namespace := strings.TrimSpace(o.Namespace)
	if namespace == "" {
		return nil, ErrInvalidNamespace
	}
	category := strings.TrimSpace(o.Category)
	if category == "" {
		return nil, ErrInvalidCategory
	}
	id := strings.TrimSpace(o.ID)
	if id == "" {
		return nil, ErrInvalidDocumentID
	}
	keyName := strings.TrimSpace(o.KeyName)
	if keyName == "" {
		return nil, ErrInvalidKeyName
	}

	body := addDocumentRequestBody{
		Namespace:       namespace,
		Category:        category,
		ID:              id,
		KeyName:         keyName,
		DocumentTime:    o.DocumentTime,
		Fields:          o.Fields,
		WithoutKeywords: o.WithoutKeywords,
		Overwrite:       o.Overwrite,
	}

	switch c := any(o.Content).(type) {
	case Text:
		if strings.TrimSpace(string(c)) == "" {
			return nil, ErrMissingDocumentContent
		}
		body.Text = string(c)
	case Markdown:
		if strings.TrimSpace(c.Content) == "" {
			return nil, ErrMissingDocumentContent
		}
		body.Markdown = c
	case Pages:
		if len(c) == 0 {
			return nil, ErrMissingDocumentContent
		}
		body.Pages = toPageBodies(c)
	case Sentences:
		if len(c) == 0 {
			return nil, ErrMissingDocumentContent
		}
		body.Sentences = toSentenceBodies(c)
	case Sections:
		if len(c) == 0 {
			return nil, ErrMissingDocumentContent
		}
		body.Sections = toSectionBodies(c)
	default:
		return nil, ErrInvalidDocumentContent
	}

	var resBody addDocumentResponseBody
	if err := s.client.request(ctx, http.MethodPost, "/v1/search/documents", body, &resBody); err != nil {
		return nil, err
	}
	res := AddDocumentResult(resBody)
	return &res, nil
}

// GetStatus checks whether a document exists and is indexed.
func (s *DocumentsService) GetStatus(ctx context.Context, namespace, category, id string) (*DocumentStatus, error) {
	namespace = strings.TrimSpace(namespace)
	if namespace == "" {
		return nil, ErrInvalidNamespace
	}
	category = strings.TrimSpace(category)
	if category == "" {
		return nil, ErrInvalidCategory
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrInvalidDocumentID
	}

	path := fmt.Sprintf("/v1/search/documents/%s/%s/%s", url.PathEscape(namespace), url.PathEscape(category), url.PathEscape(id))
	var statusBody documentStatusBody
	if err := s.client.request(ctx, http.MethodGet, path, nil, &statusBody); err != nil {
		return nil, err
	}
	return &DocumentStatus{
		Exists:       statusBody.Exists,
		IsComplete:   statusBody.IsComplete,
		ChunkCount:   statusBody.ChunkCount,
		Pages:        statusBody.Pages,
		AddTime:      statusBody.AddTime,
		DocumentTime: statusBody.DocumentTime,
	}, nil
}

// Delete removes a document from the collection.
func (s *DocumentsService) Delete(ctx context.Context, namespace, category, id string) error {
	namespace = strings.TrimSpace(namespace)
	if namespace == "" {
		return ErrInvalidNamespace
	}
	category = strings.TrimSpace(category)
	if category == "" {
		return ErrInvalidCategory
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrInvalidDocumentID
	}

	path := fmt.Sprintf("/v1/search/documents/%s/%s/%s", url.PathEscape(namespace), url.PathEscape(category), url.PathEscape(id))
	return s.client.request(ctx, http.MethodDelete, path, nil, nil)
}

// DeleteAll removes all documents for the account.
func (s *DocumentsService) DeleteAll(ctx context.Context) error {
	return s.client.request(ctx, http.MethodDelete, "/v1/search/documents", nil, nil)
}

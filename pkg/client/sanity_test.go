package client

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/customization"
)

type custMockClient struct {
	Response *customization.Customize
}

func (c custMockClient) Do(r *http.Request) (*http.Response, error) {
	m := http.NewServeMux()
	m.HandleFunc(r.URL.Path, func(w http.ResponseWriter, _ *http.Request) {
		if c.Response == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		d, _ := c.Response.ToJSON()
		_, _ = w.Write([]byte(d))
	})

	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)

	return w.Result(), nil
}

func TestSanityCheck(t *testing.T) {
	var (
		err error
		m   = custMockClient{&customization.Customize{
			AcceptedFileTypes:      "text/*,image/png,.gif",
			DisableFileAttachment:  true,
			MaxAttachmentSizeTotal: 64,
		}}
		u = "http://localhost/"
	)

	HTTPClient = &m
	defer func() { HTTPClient = http.DefaultClient }()

	s := Secret{Secret: "ohai"}

	// no attachments & attachments disabled
	err = SanityCheck(u, s)
	require.NoError(t, err)

	// attachments & attachmetns disabled
	s.Attachments = []SecretAttachment{
		{Name: "myfile.webm", Type: "video/webm", Content: []byte{0x0}},
	}

	err = SanityCheck(u, s)
	require.ErrorIs(t, err, ErrAttachmentsDisabled)

	// disallowed attachment
	m.Response.DisableFileAttachment = false
	err = SanityCheck(u, s)
	require.ErrorIs(t, err, ErrAttachmentTypeNotAllowed)

	// attachment allowed by extension
	s.Attachments = []SecretAttachment{
		{Name: "doesthiswork.gif", Type: "image/gif", Content: []byte{0x0}},
	}
	err = SanityCheck(u, s)
	require.NoError(t, err)

	// attachment allowed by mime type
	s.Attachments = []SecretAttachment{
		{Name: "doesthiswork.png", Type: "image/png", Content: []byte{0x0}},
	}
	err = SanityCheck(u, s)
	require.NoError(t, err)

	// attachment allowed by mime type wildcard
	s.Attachments = []SecretAttachment{
		{Name: "doesthiswork.md", Type: "text/markdown", Content: []byte{0x0}},
	}
	err = SanityCheck(u, s)
	require.NoError(t, err)

	// attachment too large
	s.Attachments = []SecretAttachment{
		{Name: "doesthiswork.md", Type: "text/markdown", Content: bytes.Repeat([]byte{0x0}, 128)},
	}
	err = SanityCheck(u, s)
	require.ErrorIs(t, err, ErrAttachmentsTooLarge)

	// check without settings API on instance
	m.Response = nil
	err = SanityCheck(u, s)
	require.NoError(t, err)

	// maxSecretSize boundary check (raw binary: 40B + 51B OTSGCM2 = 91B <= 100B succeeds; 60B + 51B = 111B > 100B fails)
	m.Response = &customization.Customize{MaxSecretSize: 100}
	require.NoError(t, SanityCheck(u, Secret{Secret: string(bytes.Repeat([]byte("A"), 40))}))
	err = SanityCheck(u, Secret{Secret: string(bytes.Repeat([]byte("A"), 60))})
	require.ErrorIs(t, err, ErrSecretTooLarge)
}

func TestLargeAttachmentSanityCheck(t *testing.T) {
	// Keep 600MB allocation fast & OOM-free when -race shadow memory multiplies heap usage 5x
	limit := int64(512 * 1024 * 1024)
	passSize := 128 * 1024 * 1024
	failSize := 600 * 1024 * 1024
	if isRaceBuild || testing.Short() {
		limit = 32 * 1024 * 1024
		passSize = 8 * 1024 * 1024
		failSize = 40 * 1024 * 1024
	}

	m := custMockClient{&customization.Customize{
		AcceptedFileTypes:      "@images, @archives, .iso",
		DisableFileAttachment:  false,
		MaxAttachmentSizeTotal: limit,
	}}
	u := "http://localhost/"

	HTTPClient = &m
	defer func() { HTTPClient = http.DefaultClient }()

	s1 := Secret{
		Secret: "large_attachment",
		Attachments: []SecretAttachment{
			{Name: "archive.7z", Type: "application/x-7z-compressed", Content: make([]byte, passSize)},
		},
	}
	err := SanityCheck(u, s1)
	require.NoError(t, err)

	s2 := Secret{
		Secret: "too_large_attachment",
		Attachments: []SecretAttachment{
			{Name: "disk_image.iso", Type: "application/x-iso9660-image", Content: make([]byte, failSize)},
		},
	}
	err = SanityCheck(u, s2)
	require.ErrorIs(t, err, ErrAttachmentsTooLarge)
}

func TestSanityCheckResolvedExtensionsAndLoadSettingsError(t *testing.T) {
	// LoadSettings returns non-nil HTTP error on 500 Internal Server Error (unlike 404 fallback)
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()
	_, err := LoadSettings(errSrv.URL)
	require.Error(t, err)

	// ResolvedAcceptedExtensions takes precedence and OTSM2 header overhead counts toward MaxSecretSize
	m := custMockClient{&customization.Customize{
		AcceptedFileTypes:          ".ignored",
		ResolvedAcceptedExtensions: []string{".pdf"},
		DisableFileAttachment:      false,
		MaxSecretSize:              256,
		MaxAttachmentSizeTotal:     1024,
	}}
	HTTPClient = &m
	defer func() { HTTPClient = http.DefaultClient }()

	require.NoError(t, SanityCheck("http://localhost/", Secret{
		Secret:      "ok",
		Attachments: []SecretAttachment{{Name: "doc.pdf", Type: "application/pdf", Content: []byte("pdf")}},
	}))
	err = SanityCheck("http://localhost/", Secret{
		Secret:      "ok",
		Attachments: []SecretAttachment{{Name: "doc.txt", Type: "text/plain", Content: []byte("txt")}},
	})
	require.ErrorIs(t, err, ErrAttachmentTypeNotAllowed)

	// 40B secret + 20B sender message + OTSGCM2 overhead exceeds MaxSecretSize 100
	m.Response.MaxSecretSize = 100
	err = SanityCheck("http://localhost/", Secret{
		Secret:  string(bytes.Repeat([]byte("A"), 40)),
		Message: string(bytes.Repeat([]byte("M"), 20)),
	})
	require.ErrorIs(t, err, ErrSecretTooLarge)
}

package pypi

import (
	"bytes"
	"mime/multipart"
	"net/textproto"
	"strings"
	"testing"

	"anchorage/internal/packages/pkgutil/pkgtest"
)

// R15: empty form fields with long names count against the form budget
// (they used to cost nothing and could pin gigabytes of map keys), and the
// number of parts is capped.
func TestR15FormFieldNamesCounted(t *testing.T) {
	e := newEnv(t)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	long := strings.Repeat("n", 512<<10)
	for i := 0; i < 40; i++ { // 40 x 512 KiB names > 16 MiB budget
		h := textproto.MIMEHeader{}
		h.Set("Content-Disposition", `form-data; name="`+long+string(rune('a'+i%26))+string(rune('a'+i/26))+`"`)
		mw.CreatePart(h)
	}
	mw.Close()
	r := e.Do("POST", "/repository/pypi/proj/", pkgtest.Developer, &buf, "Content-Type", mw.FormDataContentType())
	e.Expect(r, 413, "long empty field names")

	// A new buffer: the client may still be sending the refused body.
	var buf2 bytes.Buffer
	mw = multipart.NewWriter(&buf2)
	for i := 0; i < maxParts+1; i++ {
		mw.WriteField("x", "")
	}
	mw.Close()
	e.Expect(e.Do("POST", "/repository/pypi/proj/", pkgtest.Developer, &buf2, "Content-Type", mw.FormDataContentType()), 413, "too many parts")
}

package portal

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// TestStaticAssetsExist fails if a page references a /static/ file that isn't
// in the repo. CI builds images from a git checkout, so a file that exists
// locally but is untracked or gitignored ships as a 404 (that's how the
// vendored htmx went missing once, leaving every button dead).
func TestStaticAssetsExist(t *testing.T) {
	ref := regexp.MustCompile(`"/static/([^"?#]+)"`)
	for templ, dir := range map[string]string{
		"portal.templ":         "../../web/public/static",
		"../admin/admin.templ": "../../web/admin/static",
	} {
		src, err := os.ReadFile(templ)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ref.FindAllStringSubmatch(string(src), -1) {
			if _, err := os.Stat(filepath.Join(dir, m[1])); err != nil {
				t.Errorf("%s references /static/%s, which is missing from %s", templ, m[1], dir)
			}
		}
	}
}

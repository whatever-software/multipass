package multipass

import (
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

// multipass.go imports the standard library alone — no module — so the
// library has no dependencies and the file can be copied as it is.
func TestTheClientIsOneFileOfTheStandardLibrary(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "multipass.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range f.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") {
			t.Errorf("multipass.go imports %s: the standard library alone, so it has no dependencies", path)
		}
	}
}

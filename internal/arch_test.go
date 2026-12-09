package internal_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const modulePrefix = "github.com/DiogoBrazil/identra/"

type layerRule struct {
	layerPrefix string
	forbidden   []string
	allowOnly   []string // if non-empty, internal/ imports must match one of these prefixes
}

// TestArchitectureBoundaries enforces Hexagonal Architecture dependency direction
// across all production Go files in internal/ and cmd/ using stdlib go/parser.
func TestArchitectureBoundaries(t *testing.T) {
	rules := []layerRule{
		{
			layerPrefix: "internal/domain/",
			forbidden: []string{
				modulePrefix + "internal/application",
				modulePrefix + "internal/adapters",
				modulePrefix + "internal/infrastructure",
				modulePrefix + "internal/bootstrap",
				modulePrefix + "internal/testsupport",
				"github.com/jackc/pgx",
				"net/http",
				"github.com/zitadel/oidc",
				"github.com/go-jose/go-jose",
				"github.com/pquerna/otp",
				"github.com/pressly/goose",
			},
		},
		{
			layerPrefix: "internal/application/",
			forbidden: []string{
				modulePrefix + "internal/adapters",
				modulePrefix + "internal/infrastructure",
				modulePrefix + "internal/bootstrap",
				modulePrefix + "internal/testsupport",
				"github.com/jackc/pgx",
				"net/http",
				"github.com/zitadel/oidc",
				"github.com/go-jose/go-jose",
				"github.com/pquerna/otp",
				"github.com/pressly/goose",
			},
		},
		{
			layerPrefix: "internal/adapters/inbound/",
			forbidden: []string{
				modulePrefix + "internal/adapters/outbound",
				modulePrefix + "internal/infrastructure/database",
				modulePrefix + "internal/bootstrap",
				modulePrefix + "internal/testsupport",
				"github.com/jackc/pgx",
			},
		},
		{
			layerPrefix: "internal/adapters/outbound/",
			forbidden: []string{
				modulePrefix + "internal/adapters/inbound",
				modulePrefix + "internal/bootstrap",
				modulePrefix + "internal/testsupport",
			},
		},
		{
			layerPrefix: "internal/infrastructure/",
			forbidden: []string{
				modulePrefix + "internal/adapters",
				modulePrefix + "internal/application",
				modulePrefix + "internal/bootstrap",
				modulePrefix + "internal/domain",
				modulePrefix + "internal/testsupport",
			},
		},
		{
			layerPrefix: "internal/shared/",
			forbidden: []string{
				modulePrefix + "internal/adapters",
				modulePrefix + "internal/application",
				modulePrefix + "internal/bootstrap",
				modulePrefix + "internal/domain",
				modulePrefix + "internal/infrastructure",
				modulePrefix + "internal/testsupport",
			},
		},
		{
			layerPrefix: "cmd/",
			allowOnly: []string{
				modulePrefix + "internal/bootstrap",
			},
		},
	}

	repoRoot := ".."
	fset := token.NewFileSet()

	for _, dir := range []string{"internal", "cmd"} {
		root := filepath.Join(repoRoot, dir)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)

			file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				t.Errorf("parse %s: %v", rel, err)
				return nil
			}

			for _, rule := range rules {
				if !strings.HasPrefix(rel, rule.layerPrefix) {
					continue
				}
				for _, imp := range file.Imports {
					impPath := strings.Trim(imp.Path.Value, `"`)
					for _, bad := range rule.forbidden {
						if impPath == bad || strings.HasPrefix(impPath, bad+"/") {
							t.Errorf("architecture violation: %s (layer %s) must not import %q", rel, rule.layerPrefix, impPath)
						}
					}
					if len(rule.allowOnly) > 0 && strings.HasPrefix(impPath, modulePrefix+"internal/") {
						allowed := false
						for _, okPrefix := range rule.allowOnly {
							if impPath == okPrefix || strings.HasPrefix(impPath, okPrefix+"/") {
								allowed = true
								break
							}
						}
						if !allowed {
							t.Errorf("architecture violation: %s (layer %s) may only import %v from internal/, got %q", rel, rule.layerPrefix, rule.allowOnly, impPath)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
}

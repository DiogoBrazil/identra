package authweb

import (
	"embed"
	"html/template"
	"io/fs"
)

//go:embed templates/*.html static/*.css static/*.js static/*.png
var rawFS embed.FS

// StaticFS returns the embedded static stylesheet filesystem.
func StaticFS() fs.FS {
	sub, _ := fs.Sub(rawFS, "static")
	return sub
}

// ParseTemplates parses all SSR authentication templates paired with layout.html.
func ParseTemplates() (map[string]*template.Template, error) {
	pages := []string{
		"login.html",
		"register.html",
		"account.html",
		"consent.html",
		"error.html",
		"forgot_password.html",
		"reset_password.html",
		"mfa.html",
		"mfa_setup.html",
		"verify_email.html",
		"verify_email_change.html",
		"approve_email_change.html",
		"cancel_email_change.html",
		"resend_verification.html",
		"logout_confirm.html",
	}
	out := make(map[string]*template.Template, len(pages))
	for _, p := range pages {
		tmpl, err := template.ParseFS(rawFS, "templates/layout.html", "templates/"+p)
		if err != nil {
			return nil, err
		}
		out[p] = tmpl
	}
	return out, nil
}

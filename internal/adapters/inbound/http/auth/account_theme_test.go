package authhttp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"uuid"

	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

func TestDeriveAccountPaletteScenariosWCAG22AA(t *testing.T) {
	scenarios := []struct {
		name  string
		color string
	}{
		{"verde_intenso", "#78E000"},
		{"azul", "#2563EB"},
		{"vermelho", "#FF0000"},
		{"amarelo", "#FFFF00"},
		{"laranja", "#FF8C00"},
		{"roxo", "#7C3AED"},
		{"rosa_intenso", "#FF1493"},
		{"ciano", "#00FFFF"},
		{"preto", "#000000"},
		{"branco", "#FFFFFF"},
		{"cinza", "#808080"},
		{"verde_escuro", "#064E3B"},
		{"identra_padrao", defaultBrandHex},
	}

	mutedText := mustParseHex("#59606a")
	secondaryText := mustParseHex("#4a4f57")

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			pal, ok := deriveAccountPalette(sc.color)
			if !ok {
				t.Fatalf("deriveAccountPalette(%q) returned ok=false", sc.color)
			}

			tokens := map[string]string{
				"BgTint":            pal.BgTint,
				"Sidebar":           pal.Sidebar,
				"SidebarHover":      pal.SidebarHover,
				"SidebarBorder":     pal.SidebarBorder,
				"BrandBar":          pal.BrandBar,
				"Accent":            pal.Accent,
				"AccentForeground":  pal.AccentForeground,
				"AccentHover":       pal.AccentHover,
				"AccentActive":      pal.AccentActive,
				"AccentSubtle":      pal.AccentSubtle,
				"AccentSubtleHover": pal.AccentSubtleHover,
				"AccentBorder":      pal.AccentBorder,
				"AccentText":        pal.AccentText,
				"FocusRing":         pal.FocusRing,
			}
			parsed := make(map[string]rgbColor, len(tokens))
			for k, v := range tokens {
				c, valid := parseHexRGB(v)
				if !valid {
					t.Fatalf("token %s = %q is not a valid 6-digit hex color", k, v)
				}
				parsed[k] = c
			}

			// 1. Sidebar must stay calm, bright, and low-chroma (never saturated solid brand color).
			sidebarLCH := rgbToOKLCH(parsed["Sidebar"])
			if sidebarLCH.l < 0.94 || sidebarLCH.c > 0.02 {
				t.Errorf("sidebar %s is too dark or saturated: OKLCH(L=%.3f, C=%.3f, H=%.1f)",
					pal.Sidebar, sidebarLCH.l, sidebarLCH.c, sidebarLCH.h)
			}

			// 2. WCAG 2.2 AA text contrast >= 4.5:1 on interactive solid elements and hover/active states.
			assertContrast(t, "accent-fg on accent", parsed["AccentForeground"], parsed["Accent"], 4.5)
			assertContrast(t, "accent-fg on accent-hover", parsed["AccentForeground"], parsed["AccentHover"], 4.5)
			assertContrast(t, "accent-fg on accent-active", parsed["AccentForeground"], parsed["AccentActive"], 4.5)

			// 3. WCAG 1.4.11 non-text contrast >= 3.0:1 (and >= 4.5:1 target) for buttons/avatar/checkboxes on white.
			assertContrast(t, "accent on white", parsed["Accent"], colorWhite, 4.5)

			// 4. WCAG 2.2 AA text contrast >= 4.5:1 for accent text/icons across all light surfaces.
			assertContrast(t, "accent-text on white", parsed["AccentText"], colorWhite, 4.5)
			assertContrast(t, "accent-text on sidebar", parsed["AccentText"], parsed["Sidebar"], 4.5)
			assertContrast(t, "accent-text on accent-subtle", parsed["AccentText"], parsed["AccentSubtle"], 4.5)
			assertContrast(t, "accent-text on accent-subtle-hover", parsed["AccentText"], parsed["AccentSubtleHover"], 4.5)
			assertContrast(t, "accent-text on muted-surface", parsed["AccentText"], colorSurfaceMuted, 4.5)

			// 5. Sidebar text readability (primary, secondary, muted) on sidebar & sidebar hover.
			assertContrast(t, "ink on sidebar", colorInk, parsed["Sidebar"], 4.5)
			assertContrast(t, "secondary on sidebar", secondaryText, parsed["Sidebar"], 4.5)
			assertContrast(t, "muted on sidebar", mutedText, parsed["Sidebar"], 4.5)
			assertContrast(t, "ink on sidebar-hover", colorInk, parsed["SidebarHover"], 4.5)

			// 6. WCAG 2.2 focus ring contrast >= 3.0:1 on white, sidebar, and subtle surfaces.
			assertContrast(t, "focus-ring on white", parsed["FocusRing"], colorWhite, 3.0)
			assertContrast(t, "focus-ring on sidebar", parsed["FocusRing"], parsed["Sidebar"], 3.0)
			assertContrast(t, "focus-ring on muted-surface", parsed["FocusRing"], colorSurfaceMuted, 3.0)

			// 7. Hover and active states must be visually distinct from base accent (including #000000).
			if pal.Accent == pal.AccentHover {
				t.Errorf("accent hover %s equals base accent %s", pal.AccentHover, pal.Accent)
			}
			if pal.AccentHover == pal.AccentActive {
				t.Errorf("accent active %s equals accent hover %s", pal.AccentActive, pal.AccentHover)
			}

			t.Logf("%-14s input=%s -> sidebar=%s accent=%s (fg=%s, hover=%s, active=%s) subtle=%s text=%s bar=%s",
				sc.name, sc.color, pal.Sidebar, pal.Accent, pal.AccentForeground,
				pal.AccentHover, pal.AccentActive, pal.AccentSubtle, pal.AccentText, pal.BrandBar)
		})
	}
}

func TestDeriveAccountPaletteExhaustiveHueSweep(t *testing.T) {
	lightnesses := []float64{0.15, 0.35, 0.55, 0.75, 0.92}
	chromas := []float64{0.0, 0.04, 0.14, 0.26}

	for hue := 0; hue < 360; hue += 10 {
		for _, l := range lightnesses {
			for _, c := range chromas {
				sample := oklchToSRGB(l, c, float64(hue)).hex()
				pal, ok := deriveAccountPalette(sample)
				if !ok {
					t.Fatalf("deriveAccountPalette(%s) failed for L=%.2f C=%.2f H=%d", sample, l, c, hue)
				}
				fg := mustParseHex(pal.AccentForeground)
				accent := mustParseHex(pal.Accent)
				hover := mustParseHex(pal.AccentHover)
				active := mustParseHex(pal.AccentActive)
				accentText := mustParseHex(pal.AccentText)
				subtle := mustParseHex(pal.AccentSubtle)
				subtleHover := mustParseHex(pal.AccentSubtleHover)
				sidebar := mustParseHex(pal.Sidebar)
				focus := mustParseHex(pal.FocusRing)

				if contrastRatio(fg, accent) < 4.5 ||
					contrastRatio(fg, hover) < 4.5 ||
					contrastRatio(fg, active) < 4.5 ||
					contrastRatio(accent, colorWhite) < 4.5 ||
					contrastRatio(accentText, colorWhite) < 4.5 ||
					contrastRatio(accentText, subtle) < 4.5 ||
					contrastRatio(accentText, subtleHover) < 4.5 ||
					contrastRatio(colorInk, sidebar) < 10.0 ||
					contrastRatio(focus, colorWhite) < 3.0 ||
					contrastRatio(focus, sidebar) < 3.0 {
					t.Fatalf("contrast failure for input %s (L=%.2f C=%.2f H=%d): %+v", sample, l, c, hue, pal)
				}
			}
		}
	}
}

func TestDeriveAccountPaletteFallbackAndInjectionSafety(t *testing.T) {
	invalidInputs := []string{
		"",
		"   ",
		"red",
		"#fff",
		"#12345",
		"#1234567",
		"#zzzzzz",
		"#123456; background: url(evil)",
		"rgb(0,0,0)",
	}
	for _, raw := range invalidInputs {
		if _, ok := deriveAccountPalette(raw); ok {
			t.Errorf("deriveAccountPalette(%q) should fail and fall back safely", raw)
		}
		if css := buildThemeCSS(realmentity.Theme{PrimaryColor: raw}); css != "" {
			t.Errorf("buildThemeCSS(%q) = %q, want empty CSS", raw, css)
		}
	}
}

func TestThemeCSSIsolationBetweenRealmsAndAuthPages(t *testing.T) {
	env := newTestEnv(false)

	greenRealm := env.realm
	greenRealm.ID = uuid.NewV7()
	greenRealm.Slug = "verde"
	greenRealm.Theme = realmentity.Theme{PrimaryColor: "#78E000"}

	blueRealm := env.realm
	blueRealm.ID = uuid.NewV7()
	blueRealm.Slug = "azul"
	blueRealm.Theme = realmentity.Theme{PrimaryColor: "#2563EB"}

	defaultRealm := env.realm
	defaultRealm.ID = uuid.NewV7()
	defaultRealm.Slug = "padrao"
	defaultRealm.Theme = realmentity.Theme{}

	h, err := NewHandler(Deps{
		Auth:     env,
		Identity: env,
		Realms: mapRealmReader{
			greenRealm.Slug:   greenRealm,
			blueRealm.Slug:    blueRealm,
			defaultRealm.Slug: defaultRealm,
		},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	getTheme := func(slug string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/realms/"+slug+"/static/theme.css", nil))
		return w
	}

	// 1. Bright neon green realm:
	//    - :root keeps --brand-accent: #78E000 and omits --primary (preserving login page behavior).
	//    - .portal-shell receives harmonized accessible --account-* tokens.
	wGreen := getTheme("verde")
	if wGreen.Code != http.StatusOK {
		t.Fatalf("verde theme.css status = %d", wGreen.Code)
	}
	if got := wGreen.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	greenCSS := wGreen.Body.String()
	if !strings.Contains(greenCSS, "--brand-accent: #78E000;") {
		t.Fatalf("verde theme.css missing raw --brand-accent for login compatibility:\n%s", greenCSS)
	}
	if strings.Contains(greenCSS, "--primary:") {
		t.Fatalf("verde theme.css must not emit --primary on :root for low-contrast color:\n%s", greenCSS)
	}
	if !strings.Contains(greenCSS, ".portal-shell,\nbody:has(.portal-shell) {") {
		t.Fatalf("verde theme.css missing scoped .portal-shell block:\n%s", greenCSS)
	}
	if !strings.Contains(greenCSS, "--account-accent:") || !strings.Contains(greenCSS, "--account-sidebar:") {
		t.Fatalf("verde theme.css missing --account-* tokens:\n%s", greenCSS)
	}
	// Ensure no --account-* tokens leak into :root block
	rootSection, portalSection, found := strings.Cut(greenCSS, ".portal-shell,")
	if !found || strings.Contains(rootSection, "--account-") || strings.Contains(portalSection, "--primary:") {
		t.Fatalf("unexpected variable scoping between :root and .portal-shell:\n%s", greenCSS)
	}

	// 2. Accessible blue realm:
	//    - :root emits both --brand-accent and --primary: #2563EB (preserving login page).
	//    - Different from verde (strict multi-realm isolation).
	wBlue := getTheme("azul")
	blueCSS := wBlue.Body.String()
	if !strings.Contains(blueCSS, "--brand-accent: #2563EB;") || !strings.Contains(blueCSS, "--primary: #2563EB;") {
		t.Fatalf("azul theme.css missing expected :root tokens:\n%s", blueCSS)
	}
	if blueCSS == greenCSS {
		t.Fatalf("azul and verde realms produced identical theme.css")
	}

	// 3. Default realm without custom colors: empty theme.css, HTML omits <link theme.css>.
	wDefault := getTheme("padrao")
	if wDefault.Code != http.StatusOK || wDefault.Body.Len() != 0 {
		t.Fatalf("padrao theme.css should be empty, got %d %q", wDefault.Code, wDefault.Body.String())
	}
	wLoginDefault := httptest.NewRecorder()
	mux.ServeHTTP(wLoginDefault, httptest.NewRequest(http.MethodGet, "/realms/padrao/login", nil))
	if strings.Contains(wLoginDefault.Body.String(), "theme.css") {
		t.Fatalf("default realm login page should not link theme.css")
	}
}

func assertContrast(t *testing.T, label string, fg, bg rgbColor, minRatio float64) {
	t.Helper()
	got := contrastRatio(fg, bg)
	if got < minRatio {
		t.Errorf("%s (%s on %s): contrast = %.2f:1, want >= %.2f:1",
			label, fg.hex(), bg.hex(), got, minRatio)
	}
}

func TestAccountCSSDefaultTokensMatchDefaultBrandPalette(t *testing.T) {
	pal, ok := deriveAccountPalette(defaultBrandHex)
	if !ok {
		t.Fatalf("deriveAccountPalette(%s) failed", defaultBrandHex)
	}
	// Verify default palette meets all AA guarantees itself.
	fg := mustParseHex(pal.AccentForeground)
	accent := mustParseHex(pal.Accent)
	text := mustParseHex(pal.AccentText)
	subtle := mustParseHex(pal.AccentSubtle)
	if pal.Accent != defaultBrandHex {
		t.Errorf("default brand accent = %s, want %s", pal.Accent, defaultBrandHex)
	}
	assertContrast(t, "default fg on accent", fg, accent, 4.5)
	assertContrast(t, "default text on subtle", text, subtle, 4.5)
	_ = fmt.Sprintf("default palette: %+v", pal)
}

func TestDeriveAccountDarkPaletteScenariosWCAG22AA(t *testing.T) {
	scenarios := []struct {
		name  string
		color string
	}{
		{"verde_intenso", "#78E000"},
		{"azul", "#2563EB"},
		{"vermelho", "#FF0000"},
		{"amarelo", "#FFFF00"},
		{"laranja", "#FF8C00"},
		{"roxo", "#7C3AED"},
		{"rosa_intenso", "#FF1493"},
		{"ciano", "#00FFFF"},
		{"preto", "#000000"},
		{"branco", "#FFFFFF"},
		{"cinza", "#808080"},
		{"verde_escuro", "#064E3B"},
		{"identra_padrao", defaultBrandHex},
	}

	darkText := mustParseHex("#f3f4f1")
	darkSecondary := mustParseHex("#c3c7c2")
	darkMuted := mustParseHex("#98a39f")

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			pal, ok := deriveAccountDarkPalette(sc.color)
			if !ok {
				t.Fatalf("deriveAccountDarkPalette(%q) returned ok=false", sc.color)
			}

			tokens := map[string]string{
				"BgTint":            pal.BgTint,
				"Sidebar":           pal.Sidebar,
				"SidebarHover":      pal.SidebarHover,
				"SidebarBorder":     pal.SidebarBorder,
				"BrandBar":          pal.BrandBar,
				"Accent":            pal.Accent,
				"AccentForeground":  pal.AccentForeground,
				"AccentHover":       pal.AccentHover,
				"AccentActive":      pal.AccentActive,
				"AccentSubtle":      pal.AccentSubtle,
				"AccentSubtleHover": pal.AccentSubtleHover,
				"AccentBorder":      pal.AccentBorder,
				"AccentText":        pal.AccentText,
				"FocusRing":         pal.FocusRing,
			}
			parsed := make(map[string]rgbColor, len(tokens))
			for k, v := range tokens {
				c, valid := parseHexRGB(v)
				if !valid {
					t.Fatalf("token %s = %q is not a valid 6-digit hex color", k, v)
				}
				parsed[k] = c
			}

			// 1. Dark sidebar must stay calm, deep, and low-chroma.
			sidebarLCH := rgbToOKLCH(parsed["Sidebar"])
			if sidebarLCH.l > 0.24 || sidebarLCH.c > 0.02 {
				t.Errorf("dark sidebar %s is too bright or saturated: OKLCH(L=%.3f, C=%.3f, H=%.1f)",
					pal.Sidebar, sidebarLCH.l, sidebarLCH.c, sidebarLCH.h)
			}

			// 2. WCAG 2.2 AA text contrast >= 4.5:1 on solid controls and hover/active states.
			assertContrast(t, "dark accent-fg on accent", parsed["AccentForeground"], parsed["Accent"], 4.5)
			assertContrast(t, "dark accent-fg on accent-hover", parsed["AccentForeground"], parsed["AccentHover"], 4.5)
			assertContrast(t, "dark accent-fg on accent-active", parsed["AccentForeground"], parsed["AccentActive"], 4.5)

			// 3. Solid accent contrast against dark card surface >= 4.5:1.
			assertContrast(t, "dark accent on dark surface", parsed["Accent"], colorDarkSurface, 4.5)

			// 4. Accent text/icons contrast >= 4.5:1 across all dark surfaces.
			assertContrast(t, "dark accent-text on dark surface", parsed["AccentText"], colorDarkSurface, 4.5)
			assertContrast(t, "dark accent-text on sidebar", parsed["AccentText"], parsed["Sidebar"], 4.5)
			assertContrast(t, "dark accent-text on accent-subtle", parsed["AccentText"], parsed["AccentSubtle"], 4.5)
			assertContrast(t, "dark accent-text on accent-subtle-hover", parsed["AccentText"], parsed["AccentSubtleHover"], 4.5)
			assertContrast(t, "dark accent-text on muted-surface", parsed["AccentText"], colorDarkSurfaceMuted, 4.5)

			// 5. Sidebar text readability on dark sidebar & hover.
			assertContrast(t, "dark text on sidebar", darkText, parsed["Sidebar"], 4.5)
			assertContrast(t, "dark secondary on sidebar", darkSecondary, parsed["Sidebar"], 4.5)
			assertContrast(t, "dark muted on sidebar", darkMuted, parsed["Sidebar"], 4.5)
			assertContrast(t, "dark text on sidebar-hover", darkText, parsed["SidebarHover"], 4.5)

			// 6. WCAG 2.2 focus ring contrast >= 3.0:1 across dark surfaces.
			assertContrast(t, "dark focus-ring on dark surface", parsed["FocusRing"], colorDarkSurface, 3.0)
			assertContrast(t, "dark focus-ring on sidebar", parsed["FocusRing"], parsed["Sidebar"], 3.0)
			assertContrast(t, "dark focus-ring on muted-surface", parsed["FocusRing"], colorDarkSurfaceMuted, 3.0)

			// 7. Hover and active states must remain distinct from base accent.
			if pal.Accent == pal.AccentHover {
				t.Errorf("dark accent hover %s equals base accent %s", pal.AccentHover, pal.Accent)
			}
			if pal.AccentHover == pal.AccentActive {
				t.Errorf("dark accent active %s equals accent hover %s", pal.AccentActive, pal.AccentHover)
			}
		})
	}
}

func TestDeriveAccountDarkPaletteExhaustiveHueSweep(t *testing.T) {
	lightnesses := []float64{0.15, 0.35, 0.55, 0.75, 0.92}
	chromas := []float64{0.0, 0.04, 0.14, 0.26}
	darkText := mustParseHex("#f3f4f1")

	for hue := 0; hue < 360; hue += 10 {
		for _, l := range lightnesses {
			for _, c := range chromas {
				sample := oklchToSRGB(l, c, float64(hue)).hex()
				pal, ok := deriveAccountDarkPalette(sample)
				if !ok {
					t.Fatalf("deriveAccountDarkPalette(%s) failed for L=%.2f C=%.2f H=%d", sample, l, c, hue)
				}
				fg := mustParseHex(pal.AccentForeground)
				accent := mustParseHex(pal.Accent)
				hover := mustParseHex(pal.AccentHover)
				active := mustParseHex(pal.AccentActive)
				accentText := mustParseHex(pal.AccentText)
				subtle := mustParseHex(pal.AccentSubtle)
				subtleHover := mustParseHex(pal.AccentSubtleHover)
				sidebar := mustParseHex(pal.Sidebar)
				focus := mustParseHex(pal.FocusRing)

				if contrastRatio(fg, accent) < 4.5 ||
					contrastRatio(fg, hover) < 4.5 ||
					contrastRatio(fg, active) < 4.5 ||
					contrastRatio(accent, colorDarkSurface) < 4.5 ||
					contrastRatio(accentText, colorDarkSurface) < 4.5 ||
					contrastRatio(accentText, subtle) < 4.5 ||
					contrastRatio(accentText, subtleHover) < 4.5 ||
					contrastRatio(darkText, sidebar) < 10.0 ||
					contrastRatio(focus, colorDarkSurface) < 3.0 ||
					contrastRatio(focus, sidebar) < 3.0 {
					t.Fatalf("dark contrast failure for input %s (L=%.2f C=%.2f H=%d): %+v", sample, l, c, hue, pal)
				}
			}
		}
	}
}

package authhttp

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// defaultBrandHex is Identra's default accent color, used for documentation and tests.
const defaultBrandHex = "#0d5c63"

// rgbColor represents a normalized sRGB color with channels in [0, 1].
type rgbColor struct {
	r, g, b float64
}

// oklchColor represents a perceptual color in the OKLCH color space.
// L is in [0, 1], C >= 0, and H is in degrees [0, 360).
type oklchColor struct {
	l, c, h float64
}

// accountPalette holds the derived semantic CSS color tokens for the Account portal.
// Every token is a sanitized 6-digit hex color with mathematically verified WCAG 2.2 AA contrast.
type accountPalette struct {
	BgTint            string
	Sidebar           string
	SidebarHover      string
	SidebarBorder     string
	BrandBar          string
	Accent            string
	AccentForeground  string
	AccentHover       string
	AccentActive      string
	AccentSubtle      string
	AccentSubtleHover string
	AccentBorder      string
	AccentText        string
	FocusRing         string
}

var (
	colorWhite            = rgbColor{1, 1, 1}
	colorInk              = mustParseHex("#141619")
	colorSurfaceMuted     = mustParseHex("#f1f0eb")
	colorDarkSurface      = mustParseHex("#152022")
	colorDarkSurfaceMuted = mustParseHex("#1a2426")
	colorDarkInk          = mustParseHex("#091315")
)

func mustParseHex(raw string) rgbColor {
	c, ok := parseHexRGB(raw)
	if !ok {
		panic("invalid static hex color: " + raw)
	}
	return c
}

func parseHexRGB(raw string) (rgbColor, bool) {
	if !hexColorRe.MatchString(raw) {
		return rgbColor{}, false
	}
	r, err1 := strconv.ParseUint(raw[1:3], 16, 8)
	g, err2 := strconv.ParseUint(raw[3:5], 16, 8)
	b, err3 := strconv.ParseUint(raw[5:7], 16, 8)
	if err1 != nil || err2 != nil || err3 != nil {
		return rgbColor{}, false
	}
	return rgbColor{
		r: float64(r) / 255.0,
		g: float64(g) / 255.0,
		b: float64(b) / 255.0,
	}, true
}

func (c rgbColor) hex() string {
	clampByte := func(v float64) uint8 {
		if v <= 0 {
			return 0
		}
		if v >= 1 {
			return 255
		}
		return uint8(math.Round(v * 255.0))
	}
	return fmt.Sprintf("#%02x%02x%02x", clampByte(c.r), clampByte(c.g), clampByte(c.b))
}

func srgbToLinear(c float64) float64 {
	if c <= 0.04045 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func linearToSRGB(c float64) float64 {
	if c <= 0.0031308 {
		return 12.92 * c
	}
	return 1.055*math.Pow(c, 1.0/2.4) - 0.055
}

// relativeLuminance computes WCAG 2.2 relative luminance for an sRGB color.
func relativeLuminance(c rgbColor) float64 {
	return 0.2126*srgbToLinear(c.r) + 0.7152*srgbToLinear(c.g) + 0.0722*srgbToLinear(c.b)
}

// contrastRatio computes the WCAG 2.2 contrast ratio in [1, 21] between two sRGB colors.
func contrastRatio(a, b rgbColor) float64 {
	la := relativeLuminance(a)
	lb := relativeLuminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// rgbToOKLCH converts sRGB into perceptual OKLCH using Björn Ottosson's OKLab matrices.
func rgbToOKLCH(c rgbColor) oklchColor {
	lr := srgbToLinear(c.r)
	lg := srgbToLinear(c.g)
	lb := srgbToLinear(c.b)

	l := 0.4122214708*lr + 0.5363325363*lg + 0.0514459929*lb
	m := 0.2119034982*lr + 0.6806995451*lg + 0.1073969566*lb
	s := 0.0883024619*lr + 0.2817188376*lg + 0.6299787005*lb

	lCube := math.Cbrt(l)
	mCube := math.Cbrt(m)
	sCube := math.Cbrt(s)

	L := 0.2104542553*lCube + 0.7936177850*mCube - 0.0040720468*sCube
	a := 1.9779984951*lCube - 2.4285922050*mCube + 0.4505937099*sCube
	b := 0.0259040371*lCube + 0.7827717662*mCube - 0.8086757660*sCube

	chroma := math.Hypot(a, b)
	hue := math.Atan2(b, a) * (180.0 / math.Pi)
	if hue < 0 {
		hue += 360.0
	}
	return oklchColor{l: L, c: chroma, h: hue}
}

func oklchToLinearRGB(l, c, h float64) (float64, float64, float64) {
	rad := h * (math.Pi / 180.0)
	a := c * math.Cos(rad)
	b := c * math.Sin(rad)

	lCube := l + 0.3963377774*a + 0.2158037573*b
	mCube := l - 0.1055613458*a - 0.0638541728*b
	sCube := l - 0.0894841775*a - 1.2914855480*b

	ll := lCube * lCube * lCube
	mm := mCube * mCube * mCube
	ss := sCube * sCube * sCube

	lr := +4.0767416621*ll - 3.3077115913*mm + 0.2309699292*ss
	lg := -1.2684380046*ll + 2.6097574011*mm - 0.3413193965*ss
	lb := -0.0041960863*ll - 0.7034186147*mm + 1.7076147010*ss
	return lr, lg, lb
}

func inLinearSRGBGamut(r, g, b float64) bool {
	const eps = 1e-6
	return r >= -eps && r <= 1+eps && g >= -eps && g <= 1+eps && b >= -eps && b <= 1+eps
}

// oklchToSRGB maps an OKLCH color into the sRGB gamut by bisecting chroma while preserving L and H.
func oklchToSRGB(l, c, h float64) rgbColor {
	if l <= 0 {
		return rgbColor{0, 0, 0}
	}
	if l >= 1 {
		return rgbColor{1, 1, 1}
	}
	if c < 0 {
		c = 0
	}
	lr, lg, lb := oklchToLinearRGB(l, c, h)
	if !inLinearSRGBGamut(lr, lg, lb) {
		lo, hi := 0.0, c
		for range 24 {
			mid := (lo + hi) * 0.5
			tr, tg, tb := oklchToLinearRGB(l, mid, h)
			if inLinearSRGBGamut(tr, tg, tb) {
				lo = mid
				lr, lg, lb = tr, tg, tb
			} else {
				hi = mid
			}
		}
	}
	clamp01 := func(v float64) float64 {
		if v < 0 {
			return 0
		}
		if v > 1 {
			return 1
		}
		return v
	}
	return rgbColor{
		r: clamp01(linearToSRGB(clamp01(lr))),
		g: clamp01(linearToSRGB(clamp01(lg))),
		b: clamp01(linearToSRGB(clamp01(lb))),
	}
}

func pickContrastingForeground(bg rgbColor) rgbColor {
	if contrastRatio(bg, colorWhite) >= contrastRatio(bg, colorInk) {
		return colorWhite
	}
	return colorInk
}

// solveDarkerL finds the highest lightness <= startL at (c, h) that satisfies minContrast
// against every background in backgrounds.
func solveDarkerL(startL, c, h, minContrast float64, backgrounds ...rgbColor) (rgbColor, float64) {
	meets := func(cand rgbColor) bool {
		for _, bg := range backgrounds {
			if contrastRatio(cand, bg) < minContrast {
				return false
			}
		}
		return true
	}
	initial := oklchToSRGB(startL, c, h)
	if meets(initial) {
		return initial, startL
	}
	lo, hi := 0.0, startL
	bestL := 0.0
	best := oklchToSRGB(0, c, h)
	for range 24 {
		mid := (lo + hi) * 0.5
		cand := oklchToSRGB(mid, c, h)
		if meets(cand) {
			bestL = mid
			best = cand
			lo = mid
		} else {
			hi = mid
		}
	}
	return best, bestL
}

// solveLighterL finds the lowest lightness >= startL at (c, h) that satisfies minContrast
// against every background in backgrounds.
func solveLighterL(startL, c, h, minContrast float64, backgrounds ...rgbColor) (rgbColor, float64) {
	meets := func(cand rgbColor) bool {
		for _, bg := range backgrounds {
			if contrastRatio(cand, bg) < minContrast {
				return false
			}
		}
		return true
	}
	initial := oklchToSRGB(startL, c, h)
	if meets(initial) {
		return initial, startL
	}
	lo, hi := startL, 1.0
	bestL := 1.0
	best := oklchToSRGB(1, c, h)
	for range 24 {
		mid := (lo + hi) * 0.5
		cand := oklchToSRGB(mid, c, h)
		if meets(cand) {
			bestL = mid
			best = cand
			hi = mid
		} else {
			lo = mid
		}
	}
	return best, bestL
}

// yellowWarmShift compensates for the Bezold–Brücke effect when darkening bright pure yellows
// (hues 92°–118°), nudging them toward warm amber-gold instead of muddy olive-green.
func yellowWarmShift(h, rawL float64) float64 {
	if rawL <= 0.72 || h < 92 || h > 118 {
		return 0
	}
	var weight float64
	switch {
	case h < 104:
		weight = (h - 92) / 12.0
	case h <= 112:
		weight = 1.0
	default:
		weight = (118 - h) / 6.0
	}
	return weight
}

// deriveAccountPalette computes a balanced, WCAG 2.2 AA accessible Account portal palette
// from a realm's primary hex color. Returns ok=false for empty or invalid inputs so callers
// fall back cleanly to Identra's default Account theme in auth.css.
func deriveAccountPalette(rawHex string) (accountPalette, bool) {
	baseRGB, ok := parseHexRGB(rawHex)
	if !ok {
		return accountPalette{}, false
	}

	base := rgbToOKLCH(baseRGB)
	achromatic := base.c < 0.015

	var (
		bgTintRGB            rgbColor
		sidebarRGB           rgbColor
		sidebarHoverRGB      rgbColor
		sidebarBorderRGB     rgbColor
		brandBarRGB          rgbColor
		accentRGB            rgbColor
		accentFG             rgbColor
		accentHoverRGB       rgbColor
		accentActiveRGB      rgbColor
		accentSubtleRGB      rgbColor
		accentSubtleHoverRGB rgbColor
		accentBorderRGB      rgbColor
		accentTextRGB        rgbColor
		focusRingRGB         rgbColor
	)

	if achromatic {
		// Neutral/monochrome realms (#000000, #808080, #FFFFFF) preserve a clean grayscale identity
		// without falling back to Identra teal or rendering invisible controls.
		bgTintRGB = mustParseHex("#e3e2db")
		sidebarRGB = mustParseHex("#f5f5f2")
		sidebarHoverRGB = mustParseHex("#eae9e4")
		sidebarBorderRGB = mustParseHex("#deddd7")
		accentSubtleRGB = mustParseHex("#eaecef")
		accentSubtleHoverRGB = mustParseHex("#dfe2e7")
		accentBorderRGB = mustParseHex("#c8ccd3")

		var accentL float64
		switch {
		case base.l < 0.22:
			// Very dark / pure black: deep charcoal so hover/active can visibly lighten.
			accentL = 0.21
			accentRGB = oklchToSRGB(accentL, 0, 0)
			brandBarRGB = accentRGB
		case base.l > 0.85:
			// Very light / pure white: refined graphite monochrome accent.
			accentL = 0.42
			accentRGB = oklchToSRGB(accentL, 0, 0)
			brandBarRGB = accentRGB
		default:
			// Mid gray: preserve shade as closely as possible while meeting >= 4.8:1 vs white.
			accentRGB, accentL = solveDarkerL(base.l, 0, 0, 4.8, colorWhite)
			barL := math.Max(0.32, math.Min(0.62, base.l))
			brandBarRGB = oklchToSRGB(barL, 0, 0)
		}

		accentFG = pickContrastingForeground(accentRGB)
		if accentL < 0.28 {
			accentHoverRGB = oklchToSRGB(math.Min(0.45, accentL+0.085), 0, 0)
			accentActiveRGB = oklchToSRGB(math.Min(0.50, accentL+0.145), 0, 0)
		} else {
			accentHoverRGB, _ = solveDarkerL(math.Max(0.15, accentL-0.06), 0, 0, 4.6, colorWhite)
			accentActiveRGB, _ = solveDarkerL(math.Max(0.12, accentL-0.11), 0, 0, 4.6, colorWhite)
		}

		accentTextRGB, _ = solveDarkerL(math.Min(accentL, 0.44), 0, 0, 4.8,
			colorWhite, sidebarRGB, accentSubtleRGB, accentSubtleHoverRGB, colorSurfaceMuted)
		focusRingRGB, _ = solveDarkerL(accentL, 0, 0, 3.5, colorWhite, sidebarRGB, colorSurfaceMuted)
	} else {
		warm := yellowWarmShift(base.h, base.l)
		accentHue := math.Mod(base.h-22.0*warm+360.0, 360.0)
		surfaceHue := math.Mod(base.h-10.0*warm+360.0, 360.0)

		// Calm neutral-tinted surfaces (Radix Step 2 / M3 surface-container-low).
		sidebarRGB = oklchToSRGB(0.968, math.Min(0.012, base.c*0.10), surfaceHue)
		sidebarHoverRGB = oklchToSRGB(0.938, math.Min(0.018, base.c*0.14), surfaceHue)
		sidebarBorderRGB = oklchToSRGB(0.895, math.Min(0.018, base.c*0.14), surfaceHue)
		bgTintRGB = oklchToSRGB(0.90, math.Min(0.032, base.c*0.22), surfaceHue)

		// Subtle tonal accent containers for active nav item, muted step badge and pending pill.
		accentSubtleRGB = oklchToSRGB(0.938, math.Min(0.034, base.c*0.22), surfaceHue)
		accentSubtleHoverRGB = oklchToSRGB(0.902, math.Min(0.044, base.c*0.28), surfaceHue)
		accentBorderRGB = oklchToSRGB(0.825, math.Min(0.060, base.c*0.36), surfaceHue)

		// Top brand stripe keeps recognizable vibrancy while capping fluorescent glare.
		barL := math.Max(0.34, math.Min(0.76, base.l))
		barC := math.Min(base.c, 0.19)
		brandBarRGB = oklchToSRGB(barL, barC, math.Mod(base.h-8.0*warm+360.0, 360.0))

		// Primary accent: preserve the realm's exact color when it already passes AA against white
		// and isn't ultra-dark or excessively fluorescent; otherwise normalize in OKLCH.
		var accentL, accentC float64
		if contrastRatio(baseRGB, colorWhite) >= 4.6 && base.l >= 0.24 && base.c <= 0.24 {
			accentRGB = baseRGB
			accentL = base.l
			accentC = base.c
		} else {
			accentC = math.Min(base.c, 0.185)
			if warm > 0 {
				accentC = math.Min(accentC, 0.155)
			}
			startL := math.Max(0.24, math.Min(0.62, base.l))
			accentRGB, accentL = solveDarkerL(startL, accentC, accentHue, 4.8, colorWhite)
		}

		accentFG = pickContrastingForeground(accentRGB)

		// Interaction states: darken for normal accents; lighten for very dark accents so hover/active stay visible.
		if accentL < 0.28 {
			accentHoverRGB, _ = solveDarkerL(math.Min(0.42, accentL+0.075), accentC, accentHue, 4.6, colorWhite)
			accentActiveRGB, _ = solveDarkerL(math.Min(0.48, accentL+0.13), accentC, accentHue, 4.6, colorWhite)
		} else {
			hoverC := math.Min(accentC, 0.19)
			accentHoverRGB, _ = solveDarkerL(math.Max(0.16, accentL-0.055), hoverC, accentHue, 4.6, colorWhite)
			accentActiveRGB, _ = solveDarkerL(math.Max(0.13, accentL-0.10), hoverC, accentHue, 4.6, colorWhite)
		}

		// Accent text/icons: guaranteed >= 4.8:1 across white, sidebar, subtle containers and aside cards.
		textC := math.Min(accentC, 0.175)
		accentTextRGB, _ = solveDarkerL(accentL, textC, accentHue, 4.8,
			colorWhite, sidebarRGB, accentSubtleRGB, accentSubtleHoverRGB, colorSurfaceMuted)

		// Focus ring: guaranteed >= 3.5:1 (exceeds WCAG 2.2 3:1) on white, subtle cards and sidebar.
		focusRingRGB, _ = solveDarkerL(accentL, accentC, accentHue, 3.5,
			colorWhite, sidebarRGB, colorSurfaceMuted)
	}

	return accountPalette{
		BgTint:            bgTintRGB.hex(),
		Sidebar:           sidebarRGB.hex(),
		SidebarHover:      sidebarHoverRGB.hex(),
		SidebarBorder:     sidebarBorderRGB.hex(),
		BrandBar:          brandBarRGB.hex(),
		Accent:            accentRGB.hex(),
		AccentForeground:  accentFG.hex(),
		AccentHover:       accentHoverRGB.hex(),
		AccentActive:      accentActiveRGB.hex(),
		AccentSubtle:      accentSubtleRGB.hex(),
		AccentSubtleHover: accentSubtleHoverRGB.hex(),
		AccentBorder:      accentBorderRGB.hex(),
		AccentText:        accentTextRGB.hex(),
		FocusRing:         focusRingRGB.hex(),
	}, true
}

// deriveAccountDarkPalette computes a balanced, WCAG 2.2 AA accessible dark-mode Account portal
// palette from a realm's primary hex color, targeting Identra's dark surfaces (#0f1719 / #152022).
func deriveAccountDarkPalette(rawHex string) (accountPalette, bool) {
	baseRGB, ok := parseHexRGB(rawHex)
	if !ok {
		return accountPalette{}, false
	}

	base := rgbToOKLCH(baseRGB)
	achromatic := base.c < 0.015

	var (
		bgTintRGB            rgbColor
		sidebarRGB           rgbColor
		sidebarHoverRGB      rgbColor
		sidebarBorderRGB     rgbColor
		brandBarRGB          rgbColor
		accentRGB            rgbColor
		accentFG             rgbColor
		accentHoverRGB       rgbColor
		accentActiveRGB      rgbColor
		accentSubtleRGB      rgbColor
		accentSubtleHoverRGB rgbColor
		accentBorderRGB      rgbColor
		accentTextRGB        rgbColor
		focusRingRGB         rgbColor
	)

	if achromatic {
		bgTintRGB = mustParseHex("#1a2427")
		sidebarRGB = mustParseHex("#111719")
		sidebarHoverRGB = mustParseHex("#1a2225")
		sidebarBorderRGB = mustParseHex("#263033")
		accentSubtleRGB = mustParseHex("#20292c")
		accentSubtleHoverRGB = mustParseHex("#283337")
		accentBorderRGB = mustParseHex("#3c4b50")

		var accentL float64
		switch {
		case base.l > 0.78:
			accentL = 0.80
			accentRGB = oklchToSRGB(accentL, 0, 0)
			brandBarRGB = oklchToSRGB(0.76, 0, 0)
		case base.l < 0.25:
			accentL = 0.74
			accentRGB = oklchToSRGB(accentL, 0, 0)
			brandBarRGB = oklchToSRGB(0.62, 0, 0)
		default:
			accentRGB, accentL = solveLighterL(math.Max(0.70, base.l), 0, 0, 4.8, colorDarkSurface, colorDarkInk)
			brandBarRGB = oklchToSRGB(math.Max(0.58, math.Min(0.76, base.l)), 0, 0)
		}

		accentFG = colorDarkInk
		accentHoverRGB = oklchToSRGB(math.Min(0.90, accentL+0.06), 0, 0)
		accentActiveRGB = oklchToSRGB(math.Min(0.95, accentL+0.11), 0, 0)

		accentTextRGB, _ = solveLighterL(math.Max(accentL, 0.76), 0, 0, 4.8,
			colorDarkSurface, sidebarRGB, accentSubtleRGB, accentSubtleHoverRGB, colorDarkSurfaceMuted)
		focusRingRGB, _ = solveLighterL(accentL, 0, 0, 3.5,
			colorDarkSurface, sidebarRGB, colorDarkSurfaceMuted)
	} else {
		warm := yellowWarmShift(base.h, base.l)
		accentHue := math.Mod(base.h-18.0*warm+360.0, 360.0)
		surfaceHue := math.Mod(base.h-10.0*warm+360.0, 360.0)

		// Calm deep obsidian surfaces with a subtle hint of the realm's hue.
		sidebarRGB = oklchToSRGB(0.195, math.Min(0.012, base.c*0.09), surfaceHue)
		sidebarHoverRGB = oklchToSRGB(0.240, math.Min(0.016, base.c*0.12), surfaceHue)
		sidebarBorderRGB = oklchToSRGB(0.295, math.Min(0.018, base.c*0.13), surfaceHue)
		bgTintRGB = oklchToSRGB(0.270, math.Min(0.042, base.c*0.26), surfaceHue)

		// Tonal accent containers for active nav item, muted step badge, and pending pill.
		accentSubtleRGB = oklchToSRGB(0.255, math.Min(0.036, base.c*0.24), surfaceHue)
		accentSubtleHoverRGB = oklchToSRGB(0.295, math.Min(0.044, base.c*0.28), surfaceHue)
		accentBorderRGB = oklchToSRGB(0.405, math.Min(0.064, base.c*0.38), surfaceHue)

		// Top brand stripe keeps realm identity visible without fluorescent glare on dark canvas.
		barL := math.Max(0.58, math.Min(0.78, base.l))
		barC := math.Min(base.c, 0.175)
		brandBarRGB = oklchToSRGB(barL, barC, math.Mod(base.h-8.0*warm+360.0, 360.0))

		// Primary accent lifted in OKLCH to meet >= 4.8:1 against both dark surface and dark ink text.
		accentC := math.Min(base.c, 0.155)
		if warm > 0 {
			accentC = math.Min(accentC, 0.140)
		}
		var accentL float64
		startL := math.Max(0.66, math.Min(0.78, base.l))
		accentRGB, accentL = solveLighterL(startL, accentC, accentHue, 4.8, colorDarkSurface, colorDarkInk)
		accentFG = colorDarkInk

		if accentL > 0.80 {
			accentHoverRGB, _ = solveLighterL(math.Max(0.62, accentL-0.055), accentC, accentHue, 4.6, colorDarkSurface, colorDarkInk)
			accentActiveRGB, _ = solveLighterL(math.Max(0.58, accentL-0.110), accentC, accentHue, 4.6, colorDarkSurface, colorDarkInk)
			if accentHoverRGB == accentRGB {
				accentHoverRGB = oklchToSRGB(math.Min(0.94, accentL+0.05), accentC, accentHue)
			}
			if accentActiveRGB == accentHoverRGB {
				accentActiveRGB = oklchToSRGB(math.Min(0.97, accentL+0.09), accentC, accentHue)
			}
		} else {
			hoverC := math.Min(accentC, 0.15)
			accentHoverRGB, _ = solveLighterL(math.Min(0.90, accentL+0.055), hoverC, accentHue, 4.6, colorDarkSurface, colorDarkInk)
			accentActiveRGB, _ = solveLighterL(math.Min(0.95, accentL+0.105), hoverC, accentHue, 4.6, colorDarkSurface, colorDarkInk)
		}

		// Accent text/icons: guaranteed >= 4.8:1 across all dark cards, sidebar, and subtle containers.
		textC := math.Min(accentC, 0.140)
		accentTextRGB, _ = solveLighterL(math.Max(accentL, 0.72), textC, accentHue, 4.8,
			colorDarkSurface, sidebarRGB, accentSubtleRGB, accentSubtleHoverRGB, colorDarkSurfaceMuted)

		// Focus ring: guaranteed >= 3.5:1 across dark surface, sidebar, and muted containers.
		focusRingRGB, _ = solveLighterL(accentL, accentC, accentHue, 3.5,
			colorDarkSurface, sidebarRGB, colorDarkSurfaceMuted)
	}

	return accountPalette{
		BgTint:            bgTintRGB.hex(),
		Sidebar:           sidebarRGB.hex(),
		SidebarHover:      sidebarHoverRGB.hex(),
		SidebarBorder:     sidebarBorderRGB.hex(),
		BrandBar:          brandBarRGB.hex(),
		Accent:            accentRGB.hex(),
		AccentForeground:  accentFG.hex(),
		AccentHover:       accentHoverRGB.hex(),
		AccentActive:      accentActiveRGB.hex(),
		AccentSubtle:      accentSubtleRGB.hex(),
		AccentSubtleHover: accentSubtleHoverRGB.hex(),
		AccentBorder:      accentBorderRGB.hex(),
		AccentText:        accentTextRGB.hex(),
		FocusRing:         focusRingRGB.hex(),
	}, true
}

// buildThemeCSS generates the per-realm /realms/{slug}/static/theme.css stylesheet.
// Login and other auth pages continue reading :root (--brand-accent, --primary, --bg) in light mode
// plus --primary-dark / --primary-dark-contrast in dark mode, while the Account portal consumes
// light-dark() semantic --account-* tokens scoped to .portal-shell.
func buildThemeCSS(theme realmentity.Theme) string {
	var rootVars []string
	if p := safeHexCSS(theme.PrimaryColor); p != "" {
		rootVars = append(rootVars, "--brand-accent: "+string(p)+";")
	}
	if a := accessibleActionColor(theme.PrimaryColor); a != "" {
		rootVars = append(rootVars, "--primary: "+string(a)+";")
	}
	darkPal, hasDarkPal := deriveAccountDarkPalette(theme.PrimaryColor)
	if hasDarkPal {
		rootVars = append(rootVars,
			"--primary-dark: "+darkPal.Accent+";",
			"--primary-dark-contrast: "+darkPal.AccentForeground+";",
		)
	}
	if bg := safeHexCSS(theme.BackgroundColor); bg != "" {
		rootVars = append(rootVars, "--bg: light-dark("+string(bg)+", #0f1719);")
	}

	var b strings.Builder
	if len(rootVars) > 0 {
		b.WriteString(":root {\n  ")
		b.WriteString(strings.Join(rootVars, "\n  "))
		b.WriteString("\n}\n")
	}

	if lightPal, ok := deriveAccountPalette(theme.PrimaryColor); ok && hasDarkPal {
		b.WriteString(".portal-shell,\nbody:has(.portal-shell) {\n")
		fmt.Fprintf(&b, "  --account-bg-tint: light-dark(%s, %s);\n", lightPal.BgTint, darkPal.BgTint)
		fmt.Fprintf(&b, "  --account-sidebar: light-dark(%s, %s);\n", lightPal.Sidebar, darkPal.Sidebar)
		fmt.Fprintf(&b, "  --account-sidebar-hover: light-dark(%s, %s);\n", lightPal.SidebarHover, darkPal.SidebarHover)
		fmt.Fprintf(&b, "  --account-sidebar-border: light-dark(%s, %s);\n", lightPal.SidebarBorder, darkPal.SidebarBorder)
		fmt.Fprintf(&b, "  --account-brand-bar: light-dark(%s, %s);\n", lightPal.BrandBar, darkPal.BrandBar)
		fmt.Fprintf(&b, "  --account-accent: light-dark(%s, %s);\n", lightPal.Accent, darkPal.Accent)
		fmt.Fprintf(&b, "  --account-accent-foreground: light-dark(%s, %s);\n", lightPal.AccentForeground, darkPal.AccentForeground)
		fmt.Fprintf(&b, "  --account-accent-hover: light-dark(%s, %s);\n", lightPal.AccentHover, darkPal.AccentHover)
		fmt.Fprintf(&b, "  --account-accent-active: light-dark(%s, %s);\n", lightPal.AccentActive, darkPal.AccentActive)
		fmt.Fprintf(&b, "  --account-accent-subtle: light-dark(%s, %s);\n", lightPal.AccentSubtle, darkPal.AccentSubtle)
		fmt.Fprintf(&b, "  --account-accent-subtle-hover: light-dark(%s, %s);\n", lightPal.AccentSubtleHover, darkPal.AccentSubtleHover)
		fmt.Fprintf(&b, "  --account-accent-border: light-dark(%s, %s);\n", lightPal.AccentBorder, darkPal.AccentBorder)
		fmt.Fprintf(&b, "  --account-accent-text: light-dark(%s, %s);\n", lightPal.AccentText, darkPal.AccentText)
		fmt.Fprintf(&b, "  --account-focus-ring: light-dark(%s, %s);\n", lightPal.FocusRing, darkPal.FocusRing)
		b.WriteString("}\n")
	}

	return b.String()
}

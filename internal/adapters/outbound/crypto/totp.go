package crypto

import (
	"bytes"
	"image/png"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

var _ outbound.TOTPProvider = (*OTPProvider)(nil)

// OTPProvider implements outbound.TOTPProvider using github.com/pquerna/otp.
type OTPProvider struct{}

// NewOTPProvider returns a TOTP provider configured for RFC 6238 SHA-1 / 6-digit / 30s tokens.
func NewOTPProvider() *OTPProvider {
	return &OTPProvider{}
}

func (p *OTPProvider) Generate(issuer, accountName string) (string, string, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: accountName,
		Period:      30,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

func (p *OTPProvider) ValidateAt(code, secret string, now time.Time) (int64, bool) {
	period := int64(30)
	baseStep := now.Unix() / period
	opts := totp.ValidateOpts{
		Period:    uint(period),
		Skew:      0,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	}
	for _, delta := range []int64{-1, 0, 1} {
		step := baseStep + delta
		ts := time.Unix(step*period, 0).UTC()
		valid, err := totp.ValidateCustom(code, secret, ts, opts)
		if err == nil && valid {
			return step, true
		}
	}
	return 0, false
}

func (p *OTPProvider) RenderQRPNG(provisioningURI string, width, height int) ([]byte, error) {
	key, err := otp.NewKeyFromURL(provisioningURI)
	if err != nil {
		return nil, err
	}
	img, err := key.Image(width, height)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

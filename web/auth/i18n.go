package authweb

import (
	"net/http"
	"strings"
)

// Messages holds localized UI copy for SSR authentication pages.
type Messages struct {
	AuthRequestFailed    string
	InvalidAuthRequest   string
	MissingAuthRequest   string
	OIDCUnavailable      string
	SchemaUnavailable    string
	InvalidForm          string
	InvalidCSRF          string
	FormUnavailable      string
	Lang                 string
	SignInTitle          string
	SignInSubtitle       string
	IdentifierLabel      string
	PasswordLabel        string
	SignInButton         string
	NoAccountPrompt      string
	RegisterLink         string
	RegisterTitle        string
	RegisterButton       string
	HaveAccountPrompt    string
	SignInLink           string
	AccountTitle         string
	ProfileHeading       string
	SaveProfileButton    string
	PasswordHeading      string
	CurrentPasswordLabel string
	NewPasswordLabel     string
	UpdatePasswordButton string
	SessionsHeading      string
	CurrentSession       string
	RevokeSessionButton  string
	LogoutButton         string
	ErrorTitle           string
	BackToLogin          string
	SuccessSaved         string
	SuccessPassword      string
	InvalidCredentials   string
	RateLimited          string
	RegistrationGeneric  string
	WeakPassword         string
	ProtectedFieldHint   string
	ConsentTitle         string
	ConsentSubtitle      string
	ConsentAllowButton   string
	ConsentDenyButton    string
}

var translations = map[string]Messages{
	"pt-BR": {
		AuthRequestFailed:    "Não foi possível concluir a autorização.",
		InvalidAuthRequest:   "A solicitação de autorização é inválida ou expirou.",
		MissingAuthRequest:   "Falta o identificador da solicitação de autorização.",
		OIDCUnavailable:      "A autorização está temporariamente indisponível.",
		SchemaUnavailable:    "O esquema de usuários está indisponível.",
		InvalidForm:          "Verifique os dados do formulário e tente novamente.",
		InvalidCSRF:          "A validação de segurança falhou. Recarregue a página e tente novamente.",
		FormUnavailable:      "Não foi possível preparar o formulário.",
		Lang:                 "pt-BR",
		SignInTitle:          "Entrar",
		SignInSubtitle:       "Acesse sua conta com segurança",
		IdentifierLabel:      "Identificador de acesso",
		PasswordLabel:        "Senha",
		SignInButton:         "Entrar",
		NoAccountPrompt:      "Ainda não possui conta?",
		RegisterLink:         "Criar conta",
		RegisterTitle:        "Criar conta",
		RegisterButton:       "Cadastrar",
		HaveAccountPrompt:    "Já possui uma conta?",
		SignInLink:           "Entrar",
		AccountTitle:         "Minha conta",
		ProfileHeading:       "Dados do perfil",
		SaveProfileButton:    "Salvar alterações",
		PasswordHeading:      "Alterar senha",
		CurrentPasswordLabel: "Senha atual",
		NewPasswordLabel:     "Nova senha",
		UpdatePasswordButton: "Atualizar senha",
		SessionsHeading:      "Sessões ativas",
		CurrentSession:       "sessão atual",
		RevokeSessionButton:  "Encerrar",
		LogoutButton:         "Sair desta sessão",
		ErrorTitle:           "Não foi possível concluir a solicitação",
		BackToLogin:          "Voltar ao login",
		SuccessSaved:         "Perfil atualizado com sucesso.",
		SuccessPassword:      "Senha atualizada e demais sessões encerradas.",
		InvalidCredentials:   "Credenciais inválidas. Verifique seus dados e tente novamente.",
		RateLimited:          "Muitas tentativas recentes. Aguarde alguns instantes e tente novamente.",
		RegistrationGeneric:  "Não foi possível concluir o cadastro com os dados informados.",
		WeakPassword:         "A senha informada não atende ao tamanho mínimo exigido pelo realm.",
		ProtectedFieldHint:   "Campo gerenciado pelo administrador",
		ConsentTitle:         "Autorizar acesso",
		ConsentSubtitle:      "Solicita acesso às seguintes informações da sua conta:",
		ConsentAllowButton:   "Autorizar",
		ConsentDenyButton:    "Recusar",
	},
	"en": {
		AuthRequestFailed:    "Unable to complete authorization request",
		InvalidAuthRequest:   "Invalid or expired authorization request",
		MissingAuthRequest:   "Missing authRequestID",
		OIDCUnavailable:      "OIDC flow store unavailable",
		SchemaUnavailable:    "Schema unavailable",
		InvalidForm:          "Invalid form submission",
		InvalidCSRF:          "Invalid CSRF token",
		FormUnavailable:      "Failed to initialize form",
		Lang:                 "en",
		SignInTitle:          "Sign in",
		SignInSubtitle:       "Access your account securely",
		IdentifierLabel:      "Login identifier",
		PasswordLabel:        "Password",
		SignInButton:         "Sign in",
		NoAccountPrompt:      "Don't have an account?",
		RegisterLink:         "Create account",
		RegisterTitle:        "Create account",
		RegisterButton:       "Create account",
		HaveAccountPrompt:    "Already have an account?",
		SignInLink:           "Sign in",
		AccountTitle:         "My account",
		ProfileHeading:       "Profile details",
		SaveProfileButton:    "Save changes",
		PasswordHeading:      "Change password",
		CurrentPasswordLabel: "Current password",
		NewPasswordLabel:     "New password",
		UpdatePasswordButton: "Update password",
		SessionsHeading:      "Active sessions",
		CurrentSession:       "current session",
		RevokeSessionButton:  "Revoke",
		LogoutButton:         "Sign out",
		ErrorTitle:           "Unable to complete request",
		BackToLogin:          "Back to sign in",
		SuccessSaved:         "Profile updated successfully.",
		SuccessPassword:      "Password updated and other sessions revoked.",
		InvalidCredentials:   "Invalid credentials. Check your details and try again.",
		RateLimited:          "Too many recent attempts. Please wait a moment and try again.",
		RegistrationGeneric:  "Unable to complete registration with the provided details.",
		WeakPassword:         "Password does not meet the realm's minimum length.",
		ProtectedFieldHint:   "Managed by administrator",
		ConsentTitle:         "Authorize access",
		ConsentSubtitle:      "Requests access to the following account information:",
		ConsentAllowButton:   "Allow",
		ConsentDenyButton:    "Deny",
	},
}

// ResolveMessages selects pt-BR or en based on query ?lang=, realm default, or Accept-Language.
func ResolveMessages(r *http.Request, realmDefaultLocale string) Messages {
	if q := strings.TrimSpace(r.URL.Query().Get("lang")); q != "" {
		if m, ok := matchLocale(q); ok {
			return m
		}
	}
	if realmDefaultLocale != "" {
		if m, ok := matchLocale(realmDefaultLocale); ok {
			return m
		}
	}
	accept := r.Header.Get("Accept-Language")
	if strings.Contains(strings.ToLower(accept), "pt") {
		return translations["pt-BR"]
	}
	if strings.Contains(strings.ToLower(accept), "en") {
		return translations["en"]
	}
	return translations["pt-BR"]
}

func matchLocale(raw string) (Messages, bool) {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.HasPrefix(lower, "pt"):
		return translations["pt-BR"], true
	case strings.HasPrefix(lower, "en"):
		return translations["en"], true
	default:
		return Messages{}, false
	}
}

package authweb

import (
	"net/http"
	"strings"
)

// Messages holds localized UI copy for SSR authentication pages.
type Messages struct {
	AuthRequestFailed          string
	InvalidAuthRequest         string
	MissingAuthRequest         string
	OIDCUnavailable            string
	SchemaUnavailable          string
	InvalidForm                string
	InvalidCSRF                string
	FormUnavailable            string
	Lang                       string
	SignInTitle                string
	SignInSubtitle             string
	IdentifierLabel            string
	PasswordLabel              string
	SignInButton               string
	NoAccountPrompt            string
	RegisterLink               string
	RegisterTitle              string
	RegisterButton             string
	HaveAccountPrompt          string
	SignInLink                 string
	AccountTitle               string
	ProfileHeading             string
	SaveProfileButton          string
	PasswordHeading            string
	CurrentPasswordLabel       string
	NewPasswordLabel           string
	UpdatePasswordButton       string
	SessionsHeading            string
	CurrentSession             string
	RevokeSessionButton        string
	LogoutButton               string
	LogoutConfirmTitle         string
	LogoutConfirmBody          string
	LogoutConfirmButton        string
	LogoutConfirmCancel        string
	ErrorTitle                 string
	BackToLogin                string
	SuccessSaved               string
	SuccessPassword            string
	InvalidCredentials         string
	RateLimited                string
	RegistrationGeneric        string
	WeakPassword               string
	ProtectedFieldHint         string
	ConsentTitle               string
	ConsentSubtitle            string
	ConsentAllowButton         string
	ConsentDenyButton          string
	ForgotLink                 string
	ForgotTitle                string
	ForgotSubtitle             string
	ForgotButton               string
	ForgotSent                 string
	ResetTitle                 string
	ResetButton                string
	ConfirmPasswordLabel       string
	ResetInvalid               string
	ResetDone                  string
	PasswordMismatch           string
	VerifyTitle                string
	VerifySubtitlePassword     string
	VerifySubtitleConfirm      string
	VerifyButton               string
	VerifyPasswordButton       string
	VerifyInvalid              string
	VerifyDone                 string
	VerifySentTitle            string
	VerifySent                 string
	EmailNotVerified           string
	VerifyResendButton         string
	VerifyResent               string
	RevokeAllButton            string
	RevokeAllHint              string
	RegistrationDisabled       string
	ForgotUnavailableTitle     string
	ForgotUnavailableBody      string
	MFATitle                   string
	MFASubtitle                string
	MFACodeLabel               string
	MFACodeHint                string
	MFASubmitButton            string
	MFAInvalidCode             string
	MFACodeReused              string
	MFASetupTitle              string
	MFASetupSubtitle           string
	MFAScanQRHint              string
	MFAManualKeyLabel          string
	MFAConfirmCodeLabel        string
	MFAConfirmButton           string
	MFARecoveryCodesTitle      string
	MFARecoveryCodesHint       string
	MFAContinueButton          string
	AccountSubtitle            string
	AccountNavLabel            string
	TabProfile                 string
	TabSecurity                string
	TabMFA                     string
	TabSessions                string
	MFAStatusActive            string
	MFAStatusInactive          string
	MFAPolicyRequired          string
	MFAEnableButton            string
	MFADisableButton           string
	MFADisablePasswordLabel    string
	MFAChangeDeviceButton      string
	MFAChangeDeviceHint        string
	MFAChangeDevicePendingNote string
	MFARecoveryRemaining       string
	MFAInactiveHint            string
	MFAEnabledSuccess          string
	MFADisabledSuccess         string
	PasswordMinHint            string
	SessionMethodPassword      string
	SessionMethodMFA           string
	SessionExpires             string
	SessionIdleExpires         string
	SessionSignedIn            string
	NoSessionsText             string
	ActiveSessionsBadge        string
	ActiveSessionSingular      string
	AccountActiveBadge         string
	PasswordSecurityNote       string
}

var translations = map[string]Messages{
	"pt-BR": {
		AuthRequestFailed:          "Não foi possível concluir a autorização.",
		InvalidAuthRequest:         "A solicitação de autorização é inválida ou expirou.",
		MissingAuthRequest:         "Falta o identificador da solicitação de autorização.",
		OIDCUnavailable:            "A autorização está temporariamente indisponível.",
		SchemaUnavailable:          "Os atributos do usuário estão indisponíveis.",
		InvalidForm:                "Verifique os dados do formulário e tente novamente.",
		InvalidCSRF:                "A validação de segurança falhou. Recarregue a página e tente novamente.",
		FormUnavailable:            "Não foi possível preparar o formulário.",
		Lang:                       "pt-BR",
		SignInTitle:                "Entrar",
		SignInSubtitle:             "Acesse sua conta com segurança",
		IdentifierLabel:            "Identificador de acesso",
		PasswordLabel:              "Senha",
		SignInButton:               "Entrar",
		NoAccountPrompt:            "Ainda não possui conta?",
		RegisterLink:               "Criar conta",
		RegisterTitle:              "Criar conta",
		RegisterButton:             "Cadastrar",
		HaveAccountPrompt:          "Já possui uma conta?",
		SignInLink:                 "Entrar",
		AccountTitle:               "Minha conta",
		ProfileHeading:             "Dados do perfil",
		SaveProfileButton:          "Salvar alterações",
		PasswordHeading:            "Alterar senha",
		CurrentPasswordLabel:       "Senha atual",
		NewPasswordLabel:           "Nova senha",
		UpdatePasswordButton:       "Atualizar senha",
		SessionsHeading:            "Sessões ativas",
		CurrentSession:             "sessão atual",
		RevokeSessionButton:        "Encerrar",
		LogoutButton:               "Sair desta sessão",
		LogoutConfirmTitle:         "Sair da conta?",
		LogoutConfirmBody:          "Uma aplicação pediu para encerrar sua sessão. Ao confirmar, você sai desta sessão de login único e das aplicações conectadas a ela.",
		LogoutConfirmButton:        "Sair",
		LogoutConfirmCancel:        "Continuar conectado",
		ErrorTitle:                 "Não foi possível concluir a solicitação",
		BackToLogin:                "Voltar ao login",
		SuccessSaved:               "Perfil atualizado com sucesso.",
		SuccessPassword:            "Senha atualizada e demais sessões encerradas.",
		InvalidCredentials:         "Credenciais inválidas. Verifique seus dados e tente novamente.",
		RateLimited:                "Muitas tentativas recentes. Aguarde alguns instantes e tente novamente.",
		RegistrationGeneric:        "Não foi possível concluir o cadastro com os dados informados.",
		WeakPassword:               "A senha informada não atende ao tamanho mínimo exigido pelo domínio de identidade.",
		ProtectedFieldHint:         "Campo gerenciado pelo administrador",
		ConsentTitle:               "Autorizar acesso",
		ConsentSubtitle:            "Solicita acesso às seguintes informações da sua conta:",
		ConsentAllowButton:         "Autorizar",
		ConsentDenyButton:          "Recusar",
		ForgotLink:                 "Esqueci minha senha",
		ForgotTitle:                "Redefinir senha",
		ForgotSubtitle:             "Informe seu identificador de acesso. Se houver uma conta com e-mail de recuperação, enviaremos um link válido por 15 minutos.",
		ForgotButton:               "Enviar link",
		ForgotSent:                 "Se os dados corresponderem a uma conta, você receberá um e-mail com as instruções em instantes.",
		ResetTitle:                 "Criar nova senha",
		ResetButton:                "Redefinir senha",
		ConfirmPasswordLabel:       "Confirme a nova senha",
		ResetInvalid:               "O link de redefinição é inválido, expirou ou já foi utilizado. Solicite um novo link.",
		ResetDone:                  "Senha redefinida. Todas as sessões foram encerradas; entre novamente.",
		PasswordMismatch:           "As senhas informadas não coincidem.",
		VerifyTitle:                "Confirmar e-mail",
		VerifySubtitlePassword:     "Defina sua senha para confirmar o e-mail e ativar sua conta.",
		VerifySubtitleConfirm:      "Confirme seu e-mail para liberar o acesso à sua conta.",
		VerifyButton:               "Confirmar e-mail",
		VerifyPasswordButton:       "Salvar senha e confirmar",
		VerifyInvalid:              "O link de confirmação é inválido, expirou ou já foi utilizado. Entre com sua conta ou peça ao administrador um novo link.",
		VerifyDone:                 "E-mail confirmado. Agora você já pode entrar.",
		VerifySentTitle:            "Confirme seu e-mail",
		VerifySent:                 "Enviamos um link de confirmação para o seu e-mail. Abra-o em até 24 horas para definir sua senha e ativar a conta.",
		EmailNotVerified:           "Seu e-mail ainda não foi confirmado. Abra o link que enviamos ou solicite um novo abaixo.",
		VerifyResendButton:         "Reenviar link de confirmação",
		VerifyResent:               "Se o seu e-mail ainda não foi confirmado, um novo link foi enviado.",
		RevokeAllButton:            "Encerrar todas as sessões",
		RevokeAllHint:              "Sai de todos os dispositivos e aplicações, incluindo este navegador.",
		RegistrationDisabled:       "O autocadastro está desabilitado para este domínio de identidade. Contate o administrador para obter acesso.",
		ForgotUnavailableTitle:     "Redefinição de senha indisponível",
		ForgotUnavailableBody:      "A recuperação automática por e-mail não está habilitada neste domínio de identidade. Entre em contato com o administrador do domínio para redefinir sua senha.",
		MFATitle:                   "Verificação em duas etapas",
		MFASubtitle:                "Informe o código de 6 dígitos do aplicativo autenticador ou um código de recuperação.",
		MFACodeLabel:               "Código de verificação ou recuperação",
		MFACodeHint:                "Digite 6 dígitos do aplicativo (ex.: 123456) ou um código XXXX-XXXX-XXXX.",
		MFASubmitButton:            "Verificar e continuar",
		MFAInvalidCode:             "Código inválido ou expirado. Confira o código e tente novamente.",
		MFACodeReused:              "Este código TOTP já foi usado neste intervalo. Aguarde o próximo código.",
		MFASetupTitle:              "Configurar autenticação em duas etapas",
		MFASetupSubtitle:           "Este domínio de identidade exige autenticação em duas etapas para proteger sua conta.",
		MFAScanQRHint:              "Escaneie o QR Code no aplicativo autenticador (Google Authenticator, 1Password, Authy ou compatível).",
		MFAManualKeyLabel:          "Chave manual (Base32)",
		MFAConfirmCodeLabel:        "Código de 6 dígitos gerado",
		MFAConfirmButton:           "Confirmar e ativar 2FA",
		MFARecoveryCodesTitle:      "Códigos de recuperação de uso único",
		MFARecoveryCodesHint:       "Salve estes códigos em local seguro agora. Eles são mostrados uma única vez e garantem acesso caso você perca o autenticador.",
		MFAContinueButton:          "Já salvei os códigos, continuar",
		AccountSubtitle:            "Gerencie seus dados de perfil, senha, verificação em duas etapas e sessões ativas.",
		AccountNavLabel:            "Seções da conta",
		TabProfile:                 "Perfil",
		TabSecurity:                "Senha",
		TabMFA:                     "Autenticação 2FA",
		TabSessions:                "Sessões",
		MFAStatusActive:            "2FA Ativo",
		MFAStatusInactive:          "2FA Desativado",
		MFAPolicyRequired:          "Obrigatório pela política do domínio de identidade",
		MFAEnableButton:            "Configurar aplicativo autenticador",
		MFADisableButton:           "Desativar 2FA",
		MFADisablePasswordLabel:    "Senha atual para confirmar",
		MFAChangeDeviceButton:      "Trocar de dispositivo",
		MFAChangeDeviceHint:        "Cadastre um novo aplicativo autenticador. O atual continua valendo até você confirmar o novo.",
		MFAChangeDevicePendingNote: "Troca de dispositivo em andamento: o aplicativo atual continua valendo até você confirmar o código do novo.",
		MFARecoveryRemaining:       "Códigos de recuperação disponíveis",
		MFAInactiveHint:            "Adicione uma segunda camada de verificação ao entrar na sua conta.",
		MFAEnabledSuccess:          "Autenticação em duas etapas ativada com sucesso.",
		MFADisabledSuccess:         "Autenticação em duas etapas desativada.",
		PasswordMinHint:            "Tamanho mínimo exigido:",
		SessionMethodPassword:      "Senha",
		SessionMethodMFA:           "Senha + 2FA",
		SessionExpires:             "Expira em",
		SessionIdleExpires:         "Expira por inatividade",
		SessionSignedIn:            "Entrou em",
		NoSessionsText:             "Nenhuma sessão ativa encontrada.",
		ActiveSessionsBadge:        "sessões ativas",
		ActiveSessionSingular:      "sessão ativa",
		AccountActiveBadge:         "Conta ativa",
		PasswordSecurityNote:       "Ao atualizar sua senha, todas as outras sessões ativas serão desconectadas por segurança.",
	},
	"en": {
		AuthRequestFailed:          "Unable to complete authorization request",
		InvalidAuthRequest:         "Invalid or expired authorization request",
		MissingAuthRequest:         "Missing authRequestID",
		OIDCUnavailable:            "OIDC flow store unavailable",
		SchemaUnavailable:          "Schema unavailable",
		InvalidForm:                "Invalid form submission",
		InvalidCSRF:                "Invalid CSRF token",
		FormUnavailable:            "Failed to initialize form",
		Lang:                       "en",
		SignInTitle:                "Sign in",
		SignInSubtitle:             "Access your account securely",
		IdentifierLabel:            "Login identifier",
		PasswordLabel:              "Password",
		SignInButton:               "Sign in",
		NoAccountPrompt:            "Don't have an account?",
		RegisterLink:               "Create account",
		RegisterTitle:              "Create account",
		RegisterButton:             "Create account",
		HaveAccountPrompt:          "Already have an account?",
		SignInLink:                 "Sign in",
		AccountTitle:               "My account",
		ProfileHeading:             "Profile details",
		SaveProfileButton:          "Save changes",
		PasswordHeading:            "Change password",
		CurrentPasswordLabel:       "Current password",
		NewPasswordLabel:           "New password",
		UpdatePasswordButton:       "Update password",
		SessionsHeading:            "Active sessions",
		CurrentSession:             "current session",
		RevokeSessionButton:        "Revoke",
		LogoutButton:               "Sign out",
		LogoutConfirmTitle:         "Sign out?",
		LogoutConfirmBody:          "An application asked to end your session. If you confirm, you are signed out of this single sign-on session and the applications connected to it.",
		LogoutConfirmButton:        "Sign out",
		LogoutConfirmCancel:        "Stay signed in",
		ErrorTitle:                 "Unable to complete request",
		BackToLogin:                "Back to sign in",
		SuccessSaved:               "Profile updated successfully.",
		SuccessPassword:            "Password updated and other sessions revoked.",
		InvalidCredentials:         "Invalid credentials. Check your details and try again.",
		RateLimited:                "Too many recent attempts. Please wait a moment and try again.",
		RegistrationGeneric:        "Unable to complete registration with the provided details.",
		WeakPassword:               "Password does not meet the realm's minimum length.",
		ProtectedFieldHint:         "Managed by administrator",
		ConsentTitle:               "Authorize access",
		ConsentSubtitle:            "Requests access to the following account information:",
		ConsentAllowButton:         "Allow",
		ConsentDenyButton:          "Deny",
		ForgotLink:                 "Forgot password?",
		ForgotTitle:                "Reset password",
		ForgotSubtitle:             "Enter your login identifier. If an account with a recovery e-mail exists, we will send a link valid for 15 minutes.",
		ForgotButton:               "Send link",
		ForgotSent:                 "If the details match an account, you will receive an e-mail with instructions shortly.",
		ResetTitle:                 "Choose a new password",
		ResetButton:                "Reset password",
		ConfirmPasswordLabel:       "Confirm new password",
		ResetInvalid:               "The reset link is invalid, expired or already used. Request a new link.",
		ResetDone:                  "Password reset. Every session was signed out; please sign in again.",
		PasswordMismatch:           "The passwords do not match.",
		VerifyTitle:                "Confirm e-mail",
		VerifySubtitlePassword:     "Choose your password to confirm your e-mail and activate your account.",
		VerifySubtitleConfirm:      "Confirm your e-mail to unlock access to your account.",
		VerifyButton:               "Confirm e-mail",
		VerifyPasswordButton:       "Save password and confirm",
		VerifyInvalid:              "The confirmation link is invalid, expired or already used. Sign in or ask an administrator for a new link.",
		VerifyDone:                 "E-mail confirmed. You can sign in now.",
		VerifySentTitle:            "Check your e-mail",
		VerifySent:                 "We sent a confirmation link to your e-mail. Open it within 24 hours to choose your password and activate your account.",
		EmailNotVerified:           "Your e-mail is not confirmed yet. Open the link we sent or request a new one below.",
		VerifyResendButton:         "Resend confirmation link",
		VerifyResent:               "If your e-mail is still unconfirmed, a new link has been sent.",
		RevokeAllButton:            "Sign out of all sessions",
		RevokeAllHint:              "Signs out of every device and application, including this browser.",
		RegistrationDisabled:       "Self-registration is disabled for this realm. Contact an administrator to request an account.",
		ForgotUnavailableTitle:     "Password reset unavailable",
		ForgotUnavailableBody:      "Self-service password reset by e-mail is not enabled or configured for this realm. Contact your administrator for assistance.",
		MFATitle:                   "Two-factor verification",
		MFASubtitle:                "Enter the 6-digit code from your authenticator app or a recovery code.",
		MFACodeLabel:               "Verification or recovery code",
		MFACodeHint:                "Enter 6 digits from your authenticator app (e.g. 123456) or a backup code XXXX-XXXX-XXXX.",
		MFASubmitButton:            "Verify and continue",
		MFAInvalidCode:             "Invalid or expired verification code. Check your authenticator and try again.",
		MFACodeReused:              "This TOTP code was already used in the current window. Wait for the next code.",
		MFASetupTitle:              "Set up two-factor authentication",
		MFASetupSubtitle:           "This realm requires two-factor authentication to protect your account.",
		MFAScanQRHint:              "Scan this QR code with your authenticator app (Google Authenticator, 1Password, Authy, or compatible).",
		MFAManualKeyLabel:          "Manual setup key (Base32)",
		MFAConfirmCodeLabel:        "Generated 6-digit code",
		MFAConfirmButton:           "Confirm and enable 2FA",
		MFARecoveryCodesTitle:      "Single-use recovery codes",
		MFARecoveryCodesHint:       "Save these codes somewhere safe now. They are shown only once and allow sign-in if you lose your authenticator.",
		MFAContinueButton:          "I have saved my codes, continue",
		AccountSubtitle:            "Manage your profile details, password, two-factor authentication, and active sessions.",
		AccountNavLabel:            "Account sections",
		TabProfile:                 "Profile",
		TabSecurity:                "Password",
		TabMFA:                     "Two-factor (2FA)",
		TabSessions:                "Sessions",
		MFAStatusActive:            "2FA Enabled",
		MFAStatusInactive:          "2FA Disabled",
		MFAPolicyRequired:          "Required by realm policy",
		MFAEnableButton:            "Set up authenticator app",
		MFADisableButton:           "Disable 2FA",
		MFADisablePasswordLabel:    "Current password to confirm",
		MFAChangeDeviceButton:      "Change device",
		MFAChangeDeviceHint:        "Register a new authenticator app. The current one keeps working until you confirm the new one.",
		MFAChangeDevicePendingNote: "Device change in progress: your current app keeps working until you confirm a code from the new one.",
		MFARecoveryRemaining:       "Remaining recovery codes",
		MFAInactiveHint:            "Add a second verification step when signing in to your account.",
		MFAEnabledSuccess:          "Two-factor authentication enabled successfully.",
		MFADisabledSuccess:         "Two-factor authentication disabled.",
		PasswordMinHint:            "Minimum length required:",
		SessionMethodPassword:      "Password",
		SessionMethodMFA:           "Password + 2FA",
		SessionExpires:             "Expires",
		SessionIdleExpires:         "Idle timeout",
		SessionSignedIn:            "Signed in",
		NoSessionsText:             "No active sessions found.",
		ActiveSessionsBadge:        "active sessions",
		ActiveSessionSingular:      "active session",
		AccountActiveBadge:         "Active account",
		PasswordSecurityNote:       "Updating your password automatically signs out all other active sessions for security.",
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

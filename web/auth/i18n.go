package authweb

import (
	"net/http"
	"strings"
)

// Messages holds localized UI copy for SSR authentication pages.
type Messages struct {
	AuthRequestFailed             string
	InvalidAuthRequest            string
	MissingAuthRequest            string
	OIDCUnavailable               string
	SchemaUnavailable             string
	InvalidForm                   string
	InvalidCSRF                   string
	FormUnavailable               string
	Lang                          string
	SignInTitle                   string
	SignInSubtitle                string
	IdentifierLabel               string
	PasswordLabel                 string
	SignInButton                  string
	NoAccountPrompt               string
	RegisterLink                  string
	RegisterTitle                 string
	RegisterButton                string
	HaveAccountPrompt             string
	SignInLink                    string
	AccountTitle                  string
	ProfileHeading                string
	SaveProfileButton             string
	ReauthToChangeIdentifierHint  string
	PasswordHeading               string
	CurrentPasswordLabel          string
	NewPasswordLabel              string
	UpdatePasswordButton          string
	SessionsHeading               string
	CurrentSession                string
	RevokeSessionButton           string
	LogoutButton                  string
	LogoutConfirmTitle            string
	LogoutConfirmBody             string
	LogoutConfirmButton           string
	LogoutConfirmCancel           string
	ErrorTitle                    string
	BackToLogin                   string
	SuccessSaved                  string
	SuccessPassword               string
	InvalidCredentials            string
	RateLimited                   string
	RegistrationGeneric           string
	WeakPassword                  string
	ProtectedFieldHint            string
	ConsentTitle                  string
	ConsentSubtitle               string
	ConsentAllowButton            string
	ConsentDenyButton             string
	ForgotLink                    string
	ForgotTitle                   string
	ForgotSubtitle                string
	ForgotButton                  string
	ForgotSent                    string
	ResetTitle                    string
	ResetButton                   string
	ConfirmPasswordLabel          string
	ResetInvalid                  string
	ResetDone                     string
	PasswordMismatch              string
	VerifyTitle                   string
	VerifySubtitlePassword        string
	VerifySubtitleConfirm         string
	VerifyButton                  string
	VerifyPasswordButton          string
	VerifyInvalid                 string
	VerifyDone                    string
	VerifySentTitle               string
	VerifySent                    string
	EmailNotVerified              string
	VerifyResendButton            string
	VerifyResent                  string
	RevokeAllButton               string
	RevokeAllHint                 string
	RegistrationDisabled          string
	ForgotUnavailableTitle        string
	ForgotUnavailableBody         string
	MFATitle                      string
	MFASubtitle                   string
	MFACodeLabel                  string
	MFACodeHint                   string
	MFASubmitButton               string
	MFAInvalidCode                string
	MFACodeReused                 string
	MFASetupTitle                 string
	MFASetupSubtitle              string
	MFAScanQRHint                 string
	MFAManualKeyLabel             string
	MFAConfirmCodeLabel           string
	MFAConfirmButton              string
	MFARecoveryCodesTitle         string
	MFARecoveryCodesHint          string
	MFAContinueButton             string
	AccountSubtitle               string
	AccountNavLabel               string
	TabProfile                    string
	TabSecurity                   string
	TabMFA                        string
	TabSessions                   string
	MFAStatusActive               string
	MFAStatusInactive             string
	MFAPolicyRequired             string
	MFAEnableButton               string
	MFADisableButton              string
	MFADisablePasswordLabel       string
	MFAChangeDeviceButton         string
	MFAChangeDeviceHint           string
	MFAChangeDevicePendingNote    string
	MFARecoveryRemaining          string
	MFAInactiveHint               string
	MFAEnabledSuccess             string
	MFADisabledSuccess            string
	PasswordMinHint               string
	SessionMethodPassword         string
	SessionMethodMFA              string
	SessionExpires                string
	SessionIdleExpires            string
	SessionSignedIn               string
	NoSessionsText                string
	ActiveSessionsBadge           string
	ActiveSessionSingular         string
	AccountActiveBadge            string
	PasswordSecurityNote          string
	SkipToContent                 string
	LogoutAriaLabel               string
	EmailVerifiedBadge            string
	MemberSinceLabel              string
	ProfileSubtitle               string
	SecuritySubtitle              string
	MFASubtitleAccount            string
	SessionsSubtitle              string
	EditableProfileHeading        string
	ManagedProfileHeading         string
	ManagedProfileNote            string
	NoEditableFieldsNote          string
	NoProfileFieldsNote           string
	EmptyFieldValue               string
	BooleanYes                    string
	BooleanNo                     string
	PasswordGuidelinesHeading     string
	PasswordRuleLength            string
	PasswordRuleChars             string
	PasswordRuleSessions          string
	PasswordRuleMFAHint           string
	PasswordRuleMFALink           string
	MFAMethodLabel                string
	MFAMethodValue                string
	MFAStep1Title                 string
	MFAStep2Title                 string
	MFAChangeDeviceTitle          string
	MFADisableTitle               string
	MFADisableWarning             string
	MFABenefitApps                string
	MFABenefitCodes               string
	MFABenefitSessions            string
	MFAStatusBadgeShortOn         string
	MFAStatusBadgeShortOff        string
	SessionsSummaryCountLabel     string
	SessionsSummaryAuthLabel      string
	SessionLabelCurrent           string
	SessionLabelOther             string
	DangerZoneHeading             string
	RevokeAllConfirmButton        string
	RevokeSessionSRPrefix         string
	DeleteAccountTitle            string
	DeleteAccountSummary          string
	DeleteAccountWarning          string
	DeleteAccountConfirmLabel     string
	DeleteAccountConfirmError     string
	DeleteAccountButton           string
	DeleteAccountDisabled         string
	AccountDeletedSuccess         string
	LoadingAriaLabel              string
	LoadingDefault                string
	LoadingSignIn                 string
	LoadingResendVerify           string
	LoadingMFAVerify              string
	LoadingMFAConfirm             string
	LoadingMFAEnroll              string
	LoadingMFADisable             string
	LoadingRegister               string
	LoadingForgot                 string
	LoadingReset                  string
	LoadingVerify                 string
	LoadingConsentAllow           string
	LoadingConsentDeny            string
	LoadingSaveProfile            string
	LoadingUpdatePassword         string
	LoadingRevokeSession          string
	LoadingRevokeAll              string
	LoadingDeleteAccount          string
	LoadingLogout                 string
	LoadingRequestEmailChange     string
	LoadingCancelEmailChange      string
	LoadingConfirmEmailChange     string
	AccountEmailHeading           string
	AccountEmailSubtitle          string
	AccountEmailSubtitleNotLogin  string
	CurrentEmailLabel             string
	EmailNotVerifiedBadge         string
	PendingEmailHeading           string
	PendingEmailLabel             string
	PendingEmailExpiresLabel      string
	PendingEmailNotice            string
	PendingEmailResendButton      string
	PendingEmailCancelButton      string
	ChangeEmailSummary            string
	ChangeEmailHint               string
	NewEmailLabel                 string
	ChangeEmailSubmitButton       string
	EmailChangeUnavailableNote    string
	EmailChangeRequestedSuccess   string
	EmailChangeResentSuccess      string
	EmailChangeCancelledSuccess   string
	EmailChangeConfirmedSuccess   string
	EmailChangeSameError          string
	EmailChangeDuplicateError     string
	EmailChangeInvalidError       string
	EmailChangeCooldownError      string
	EmailChangeNotEditableError   string
	EmailChangeDeliveryError      string
	EmailChangeNoPendingError     string
	ProfileDuplicateError         string
	ProfileConflictError          string
	ProfileValidationError        string
	ProfileNotEditableError       string
	VerifyEmailChangeTitle        string
	VerifyEmailChangeSubtitle     string
	VerifyEmailChangeCurrentLabel string
	VerifyEmailChangeNewLabel     string
	VerifyEmailChangeButton       string
	VerifyEmailChangeInvalid      string
	VerifyEmailChangeDoneLogin    string
	CancelEmailChangeTitle        string
	CancelEmailChangeSubtitle     string
	CancelEmailChangeButton       string
	CancelEmailChangeDone         string
	CancelEmailChangeInvalid      string
	EmailChangeAwaitingCurrent    string
	EmailChangeAwaitingNew        string
	EmailChangeNoLongerAllowed    string
	EmailChangeTemporaryError     string
	PendingEmailBothNotice        string
	PendingEmailNewStatus         string
	PendingEmailCurrentStatus     string
	PendingEmailConfirmed         string
	PendingEmailAwaiting          string
	PendingEmailLostAccess        string
	ApproveEmailChangeTitle       string
	ApproveEmailChangeSubtitle    string
	ApproveEmailChangeButton      string
	ApproveEmailChangeNotMe       string
	PasswordCancelsEmailChange    string
	AccountVerifyHint             string
	AccountVerifySent             string
	EmailDialogTitle              string
	EmailDialogNew                string
	EmailDialogBoth               string
	EmailDialogOnlyNew            string
	EmailDialogKeep               string
	EmailDialogExpiry             string
	EmailDialogDone               string
	EmailDialogConfirm            string
	EmailDialogBack               string
	ResendVerifyLink              string
	ResendVerifyTitle             string
	ResendVerifySubtitle          string
	ResendVerifyButton            string
	ResendVerifySent              string
	ResendVerifyUnavailable       string
	NotificationsLabel            string
	DismissAlertLabel             string
	AvatarSectionHeading          string
	AvatarOptionalBadge           string
	AvatarFormatHint              string
	AvatarChooseButton            string
	AvatarChangeButton            string
	AvatarSaveButton              string
	AvatarRemoveButton            string
	AvatarClearSelectionButton    string
	AvatarLoadingSave             string
	AvatarLoadingRemove           string
	AvatarUpdatedSuccess          string
	AvatarRemovedSuccess          string
	AvatarTooLargeError           string
	AvatarUnsupportedFormatError  string
	AvatarInvalidError            string
	AvatarRatioError              string
	AvatarDimensionsError         string
	AvatarMissingFileError        string
	AvatarNotEditableError        string
	AvatarNotEnabledError         string
	AvatarSelectedStatus          string
	ThemeSwitchToDark             string
	ThemeSwitchToLight            string
	ShowPasswordLabel             string
	HidePasswordLabel             string
	CopyManualKeyLabel            string
	CopyRecoveryCodesLabel        string
	CopiedLabel                   string
	CopyFailedLabel               string
	CurrentPasswordIncorrect      string
	ProfileDuplicateFieldError    string
	AttrErrRequired               string
	AttrErrInvalidEmail           string
	AttrErrInvalidCPF             string
	AttrErrInvalidCNPJ            string
	AttrErrInvalidPhone           string
	AttrErrInvalidDate            string
	AttrErrInvalidDateTime        string
	AttrErrInvalidInteger         string
	AttrErrInvalidNumber          string
	AttrErrInvalidEnum            string
	AttrErrMinLength              string
	AttrErrMaxLength              string
	AttrErrMinValue               string
	AttrErrMaxValue               string
	AttrErrPattern                string
	AttrErrProfileTooLarge        string
}

var translations = map[string]Messages{
	"pt-BR": {
		AuthRequestFailed:             "Não foi possível concluir a autorização.",
		InvalidAuthRequest:            "A solicitação de autorização é inválida ou expirou.",
		MissingAuthRequest:            "Falta o identificador da solicitação de autorização.",
		OIDCUnavailable:               "A autorização está temporariamente indisponível.",
		SchemaUnavailable:             "Os atributos do usuário estão indisponíveis.",
		InvalidForm:                   "Verifique os dados do formulário e tente novamente.",
		InvalidCSRF:                   "Sua sessão desta página expirou. Recarregue e tente novamente.",
		FormUnavailable:               "Não foi possível preparar o formulário.",
		Lang:                          "pt-BR",
		SignInTitle:                   "Entrar",
		SignInSubtitle:                "Acesse sua conta com segurança",
		IdentifierLabel:               "Identificador de acesso",
		PasswordLabel:                 "Senha",
		SignInButton:                  "Entrar",
		NoAccountPrompt:               "Ainda não possui conta?",
		RegisterLink:                  "Criar conta",
		RegisterTitle:                 "Criar conta",
		RegisterButton:                "Cadastrar",
		HaveAccountPrompt:             "Já possui uma conta?",
		SignInLink:                    "Entrar",
		AccountTitle:                  "Minha conta",
		ProfileHeading:                "Dados do perfil",
		SaveProfileButton:             "Salvar alterações",
		ReauthToChangeIdentifierHint:  "Para alterar o e-mail de login ou de recuperação, confirme sua senha atual (e o código 2FA, se ativo).",
		PasswordHeading:               "Alterar senha",
		CurrentPasswordLabel:          "Senha atual",
		NewPasswordLabel:              "Nova senha",
		UpdatePasswordButton:          "Atualizar senha",
		SessionsHeading:               "Sessões ativas",
		CurrentSession:                "sessão atual",
		RevokeSessionButton:           "Encerrar",
		LogoutButton:                  "Sair",
		LogoutAriaLabel:               "Sair desta sessão",
		LogoutConfirmTitle:            "Sair da conta?",
		LogoutConfirmBody:             "Uma aplicação pediu para encerrar sua sessão. Ao confirmar, você sai desta sessão de login único e das aplicações conectadas a ela.",
		LogoutConfirmButton:           "Sair",
		LogoutConfirmCancel:           "Continuar conectado",
		ErrorTitle:                    "Não foi possível concluir a solicitação",
		BackToLogin:                   "Voltar ao login",
		SuccessSaved:                  "Alterações salvas com sucesso.",
		SuccessPassword:               "Senha atualizada! Suas outras sessões foram encerradas por segurança.",
		InvalidCredentials:            "Dados de acesso incorretos. Confira e tente novamente.",
		RateLimited:                   "Muitas tentativas recentes. Aguarde alguns instantes e tente novamente.",
		RegistrationGeneric:           "Não foi possível concluir o cadastro com os dados informados. Revise os campos ou tente entrar caso já possua uma conta.",
		WeakPassword:                  "Sua senha é muito curta. Use pelo menos o tamanho mínimo indicado.",
		ProtectedFieldHint:            "Campo gerenciado pelo administrador",
		ConsentTitle:                  "Autorizar acesso",
		ConsentSubtitle:               "Solicita acesso às seguintes informações da sua conta:",
		ConsentAllowButton:            "Autorizar",
		ConsentDenyButton:             "Recusar",
		ForgotLink:                    "Esqueci minha senha",
		ForgotTitle:                   "Redefinir senha",
		ForgotSubtitle:                "Informe seu identificador de acesso. Se houver uma conta com e-mail de recuperação, enviaremos um link válido por 15 minutos.",
		ForgotButton:                  "Enviar link",
		ForgotSent:                    "Se os dados corresponderem a uma conta, você receberá um e-mail com as instruções em instantes.",
		ResetTitle:                    "Criar nova senha",
		ResetButton:                   "Redefinir senha",
		ConfirmPasswordLabel:          "Confirme a nova senha",
		ResetInvalid:                  "O link de redefinição é inválido, expirou ou já foi utilizado. Solicite um novo link.",
		ResetDone:                     "Senha redefinida com sucesso! Entre novamente com sua nova senha.",
		PasswordMismatch:              "As senhas informadas não coincidem.",
		VerifyTitle:                   "Confirmar e-mail",
		VerifySubtitlePassword:        "Defina sua senha para confirmar o e-mail e ativar sua conta.",
		VerifySubtitleConfirm:         "Confirme seu e-mail para liberar o acesso à sua conta.",
		VerifyButton:                  "Confirmar e-mail",
		VerifyPasswordButton:          "Salvar senha e confirmar",
		VerifyInvalid:                 "O link de confirmação é inválido, expirou ou já foi utilizado. Entre com sua conta ou peça ao administrador um novo link.",
		VerifyDone:                    "E-mail confirmado! Você já pode entrar na sua conta.",
		VerifySentTitle:               "Confirme seu e-mail",
		VerifySent:                    "Enviamos um link de confirmação para o seu e-mail. Abra-o em até 24 horas para definir sua senha e ativar a conta.",
		EmailNotVerified:              "Seu e-mail ainda não foi confirmado. Abra o link que enviamos ou solicite um novo abaixo.",
		VerifyResendButton:            "Reenviar link de confirmação",
		VerifyResent:                  "Se o seu e-mail ainda não foi confirmado, um novo link foi enviado.",
		RevokeAllButton:               "Encerrar todas as sessões",
		RevokeAllHint:                 "Sai de todos os dispositivos e aplicações, incluindo este navegador.",
		RegistrationDisabled:          "O autocadastro está desabilitado para este domínio de identidade. Contate o administrador para obter acesso.",
		ForgotUnavailableTitle:        "Redefinição de senha indisponível",
		ForgotUnavailableBody:         "A recuperação automática por e-mail não está habilitada neste domínio de identidade. Entre em contato com o administrador do domínio para redefinir sua senha.",
		MFATitle:                      "Verificação em duas etapas",
		MFASubtitle:                   "Informe o código de 6 dígitos do aplicativo autenticador ou um código de recuperação.",
		MFACodeLabel:                  "Código de verificação ou recuperação",
		MFACodeHint:                   "Digite 6 dígitos do aplicativo (ex.: 123456) ou um código XXXX-XXXX-XXXX.",
		MFASubmitButton:               "Verificar e continuar",
		MFAInvalidCode:                "Código inválido ou expirado. Confira o código e tente novamente.",
		MFACodeReused:                 "Este código já foi usado. Aguarde alguns segundos pelo próximo código no aplicativo.",
		MFASetupTitle:                 "Configurar autenticação em duas etapas",
		MFASetupSubtitle:              "Este domínio de identidade exige autenticação em duas etapas para proteger sua conta.",
		MFAScanQRHint:                 "Escaneie o QR Code no aplicativo autenticador (Google Authenticator, 1Password, Authy ou compatível).",
		MFAManualKeyLabel:             "Chave manual (Base32)",
		MFAConfirmCodeLabel:           "Código de 6 dígitos gerado",
		MFAConfirmButton:              "Confirmar e ativar 2FA",
		MFARecoveryCodesTitle:         "Códigos de recuperação de uso único",
		MFARecoveryCodesHint:          "Salve estes códigos em local seguro agora. Eles são mostrados uma única vez e garantem acesso caso você perca o autenticador.",
		MFAContinueButton:             "Já salvei os códigos, continuar",
		AccountSubtitle:               "Gerencie seus dados de perfil, senha, verificação em duas etapas e sessões ativas.",
		AccountNavLabel:               "Seções da conta",
		TabProfile:                    "Perfil",
		TabSecurity:                   "Senha",
		TabMFA:                        "Autenticação 2FA",
		TabSessions:                   "Sessões",
		MFAStatusActive:               "2FA Ativo",
		MFAStatusInactive:             "2FA Desativado",
		MFAPolicyRequired:             "Obrigatório pela política do domínio de identidade",
		MFAEnableButton:               "Configurar aplicativo autenticador",
		MFADisableButton:              "Desativar 2FA",
		MFADisablePasswordLabel:       "Senha atual para confirmar",
		MFAChangeDeviceButton:         "Trocar de dispositivo",
		MFAChangeDeviceHint:           "Cadastre um novo aplicativo autenticador. O atual continua valendo até você confirmar o novo.",
		MFAChangeDevicePendingNote:    "Troca de dispositivo em andamento: o aplicativo atual continua valendo até você confirmar o código do novo.",
		MFARecoveryRemaining:          "Códigos de recuperação disponíveis",
		MFAInactiveHint:               "Adicione uma segunda camada de verificação ao entrar na sua conta.",
		MFAEnabledSuccess:             "Verificação em duas etapas ativada com sucesso.",
		MFADisabledSuccess:            "Verificação em duas etapas desativada.",
		PasswordMinHint:               "Tamanho mínimo exigido:",
		SessionMethodPassword:         "Senha",
		SessionMethodMFA:              "Senha + 2FA",
		SessionExpires:                "Expira em",
		SessionIdleExpires:            "Expira por inatividade",
		SessionSignedIn:               "Entrou em",
		NoSessionsText:                "Nenhuma sessão ativa encontrada.",
		ActiveSessionsBadge:           "sessões ativas",
		ActiveSessionSingular:         "sessão ativa",
		AccountActiveBadge:            "Conta ativa",
		PasswordSecurityNote:          "Ao atualizar sua senha, todas as outras sessões ativas serão desconectadas por segurança.",
		SkipToContent:                 "Pular para o conteúdo principal",
		EmailVerifiedBadge:            "E-mail verificado",
		MemberSinceLabel:              "Conta criada em",
		ProfileSubtitle:               "Atualize suas informações pessoais exibidas nas aplicações conectadas.",
		SecuritySubtitle:              "Mantenha sua senha forte e atualizada para proteger o acesso à conta.",
		MFASubtitleAccount:            "Adicione uma segunda camada de proteção usando um aplicativo autenticador.",
		SessionsSubtitle:              "Revise onde sua conta está conectada e encerre acessos que não reconhece.",
		EditableProfileHeading:        "Informações editáveis",
		ManagedProfileHeading:         "Dados gerenciados pela organização",
		ManagedProfileNote:            "Estes dados são mantidos pelo administrador do domínio e não podem ser alterados por aqui.",
		NoEditableFieldsNote:          "Todos os campos do seu perfil são gerenciados pelo administrador deste domínio.",
		NoProfileFieldsNote:           "Nenhum atributo de perfil está visível para esta conta.",
		EmptyFieldValue:               "Não informado",
		BooleanYes:                    "Sim",
		BooleanNo:                     "Não",
		PasswordGuidelinesHeading:     "Requisitos e impacto",
		PasswordRuleLength:            "Mínimo de",
		PasswordRuleChars:             "caracteres",
		PasswordRuleSessions:          "Outras sessões ativas serão encerradas imediatamente após a alteração.",
		PasswordRuleMFAHint:           "Aumente a proteção ativando a verificação em duas etapas (2FA).",
		PasswordRuleMFALink:           "Configurar 2FA",
		MFAMethodLabel:                "Método ativo",
		MFAMethodValue:                "Aplicativo autenticador (TOTP)",
		MFAStep1Title:                 "1. Escaneie o QR Code ou insira a chave",
		MFAStep2Title:                 "2. Confirme o código gerado",
		MFAChangeDeviceTitle:          "Trocar dispositivo autenticador",
		MFADisableTitle:               "Desativar verificação em duas etapas",
		MFADisableWarning:             "Remover o 2FA reduz a proteção da sua conta. Informe sua senha atual e um código válido para confirmar.",
		MFABenefitApps:                "Compatível com Google Authenticator, 1Password, Authy e outros apps TOTP.",
		MFABenefitCodes:               "Inclui 10 códigos de recuperação de uso único para emergências.",
		MFABenefitSessions:            "Ativar ou trocar o dispositivo encerra outras sessões automaticamente.",
		MFAStatusBadgeShortOn:         "Ativo",
		MFAStatusBadgeShortOff:        "Inativo",
		SessionsSummaryCountLabel:     "Sessões ativas",
		SessionsSummaryAuthLabel:      "Sessão atual autenticada com",
		SessionLabelCurrent:           "Esta sessão",
		SessionLabelOther:             "Sessão",
		DangerZoneHeading:             "Zona de perigo",
		RevokeAllConfirmButton:        "Confirmar e encerrar todas",
		RevokeSessionSRPrefix:         "sessão",
		DeleteAccountTitle:            "Excluir minha conta",
		DeleteAccountSummary:          "Remove permanentemente seus dados, credenciais e sessões deste domínio.",
		DeleteAccountWarning:          "Esta ação é irreversível. Seu perfil, credenciais, configurações de 2FA, autorizações e todas as sessões ativas serão excluídos imediatamente.",
		DeleteAccountConfirmLabel:     "Entendo que esta ação é permanente e não pode ser desfeita.",
		DeleteAccountConfirmError:     "Marque a caixa de confirmação para continuar com a exclusão da conta.",
		DeleteAccountButton:           "Excluir conta permanentemente",
		DeleteAccountDisabled:         "A exclusão de conta pelo próprio usuário está desabilitada neste domínio de identidade.",
		AccountDeletedSuccess:         "Sua conta foi excluída permanentemente e todas as sessões foram encerradas.",
		LoadingAriaLabel:              "Processando solicitação",
		LoadingDefault:                "Processando…",
		LoadingSignIn:                 "Verificando credenciais…",
		LoadingResendVerify:           "Reenviando link…",
		LoadingMFAVerify:              "Verificando código 2FA…",
		LoadingMFAConfirm:             "Ativando 2FA…",
		LoadingMFAEnroll:              "Preparando cadastro 2FA…",
		LoadingMFADisable:             "Desativando 2FA…",
		LoadingRegister:               "Criando conta…",
		LoadingForgot:                 "Enviando link…",
		LoadingReset:                  "Redefinindo senha…",
		LoadingVerify:                 "Confirmando e-mail…",
		LoadingConsentAllow:           "Autorizando acesso…",
		LoadingConsentDeny:            "Recusando acesso…",
		LoadingSaveProfile:            "Salvando alterações…",
		LoadingUpdatePassword:         "Atualizando senha…",
		LoadingRevokeSession:          "Encerrando sessão…",
		LoadingRevokeAll:              "Encerrando todas as sessões…",
		LoadingDeleteAccount:          "Excluindo conta…",
		LoadingLogout:                 "Saindo…",
		LoadingRequestEmailChange:     "Solicitando alteração…",
		LoadingCancelEmailChange:      "Cancelando alteração…",
		LoadingConfirmEmailChange:     "Confirmando e-mail…",
		AccountEmailHeading:           "E-mail da conta",
		AccountEmailSubtitle:          "Usado para autenticação, verificação e alertas de segurança.",
		AccountEmailSubtitleNotLogin:  "Usado para recuperação de senha e alertas de segurança.",
		CurrentEmailLabel:             "E-mail atual",
		EmailNotVerifiedBadge:         "Não verificado",
		PendingEmailHeading:           "Alteração de e-mail pendente",
		PendingEmailLabel:             "Novo e-mail pendente",
		PendingEmailExpiresLabel:      "Link válido até",
		PendingEmailNotice:            "Confirme pelo link enviado ao novo endereço para concluir a alteração. Seu e-mail atual continua ativo para login e recuperação até a confirmação.",
		PendingEmailResendButton:      "Reenviar link",
		PendingEmailCancelButton:      "Cancelar alteração",
		ChangeEmailSummary:            "Alterar endereço de e-mail",
		ChangeEmailHint:               "Enviaremos um link de confirmação para o novo e-mail e um aviso para o e-mail atual, com opção de cancelar. Dependendo da segurança da conta, o e-mail atual também precisará autorizar.",
		NewEmailLabel:                 "Novo e-mail",
		ChangeEmailSubmitButton:       "Solicitar alteração",
		EmailChangeUnavailableNote:    "A alteração de e-mail requer que o envio de e-mails esteja configurado neste domínio.",
		EmailChangeRequestedSuccess:   "Solicitação registrada! Confira a caixa de entrada do novo e-mail e do atual para confirmar.",
		EmailChangeResentSuccess:      "Reenviamos o link de confirmação para os endereços pendentes. Os links anteriores não valem mais.",
		EmailChangeCancelledSuccess:   "Alteração de e-mail cancelada. Seu endereço atual continua o mesmo.",
		EmailChangeConfirmedSuccess:   "Tudo certo! Seu novo e-mail foi confirmado e já está ativo na sua conta.",
		EmailChangeSameError:          "Esse já é o seu e-mail atual. Informe um endereço diferente.",
		EmailChangeDuplicateError:     "Este endereço de e-mail já está em uso em outra conta.",
		EmailChangeInvalidError:       "Informe um endereço de e-mail válido.",
		EmailChangeCooldownError:      "Aguarde alguns instantes antes de solicitar outro link de confirmação.",
		EmailChangeNotEditableError:   "O e-mail desta conta é gerenciado pela organização e não pode ser alterado aqui.",
		EmailChangeDeliveryError:      "Não foi possível enviar o e-mail de confirmação agora. Tente novamente em instantes.",
		EmailChangeNoPendingError:     "Não há nenhuma solicitação de alteração de e-mail pendente.",
		ProfileDuplicateError:         "Um dos valores informados já está em uso em outra conta.",
		ProfileConflictError:          "Seu perfil foi alterado em outra aba ou sessão. Recarregue a página e tente novamente.",
		ProfileValidationError:        "Verifique os campos informados e tente novamente.",
		ProfileNotEditableError:       "Um ou mais campos enviados são gerenciados pela organização e não podem ser alterados.",
		VerifyEmailChangeTitle:        "Confirmar novo e-mail",
		VerifyEmailChangeSubtitle:     "Confirme abaixo para efetivar a alteração do endereço de e-mail da sua conta.",
		VerifyEmailChangeCurrentLabel: "E-mail atual",
		VerifyEmailChangeNewLabel:     "Novo e-mail",
		VerifyEmailChangeButton:       "Confirmar novo e-mail",
		VerifyEmailChangeInvalid:      "Link de confirmação inválido, expirado ou já utilizado.",
		VerifyEmailChangeDoneLogin:    "Novo endereço de e-mail confirmado e verificado com sucesso. Entre novamente usando seu novo e-mail.",
		CancelEmailChangeTitle:        "Cancelar alteração de e-mail",
		CancelEmailChangeSubtitle:     "Se você não solicitou esta alteração, confirme o cancelamento abaixo para manter seu endereço atual.",
		CancelEmailChangeButton:       "Cancelar alteração pendente",
		CancelEmailChangeDone:         "Alteração de e-mail cancelada. Seu endereço anterior permanece inalterado. Se você não reconhece esta tentativa, recomendamos alterar sua senha.",
		CancelEmailChangeInvalid:      "Link de cancelamento inválido, expirado ou solicitação já encerrada.",
		EmailChangeAwaitingCurrent:    "Novo e-mail confirmado. Para concluir a alteração, abra também o link enviado ao seu e-mail atual.",
		EmailChangeAwaitingNew:        "Alteração autorizada pelo seu e-mail atual. Para concluir, abra também o link enviado ao novo e-mail.",
		EmailChangeNoLongerAllowed:    "Esta alteração não pode mais ser concluída com as regras atuais do domínio. Procure o administrador.",
		EmailChangeTemporaryError:     "Não foi possível concluir agora. Tente abrir o mesmo link novamente em instantes: ele continua válido.",
		PendingEmailBothNotice:        "A alteração só é concluída depois que o novo endereço e o atual confirmarem pelos links enviados. Até lá, seu e-mail atual continua ativo para login e recuperação.",
		PendingEmailNewStatus:         "Novo e-mail",
		PendingEmailCurrentStatus:     "E-mail atual",
		PendingEmailConfirmed:         "Confirmado",
		PendingEmailAwaiting:          "Aguardando confirmação",
		PendingEmailLostAccess:        "Sem acesso ao e-mail atual? Procure o administrador para alterar o endereço.",
		ApproveEmailChangeTitle:       "Autorizar alteração de e-mail",
		ApproveEmailChangeSubtitle:    "Sua conta deixará de usar este endereço. Só autorize se foi você quem solicitou a alteração.",
		ApproveEmailChangeButton:      "Autorizar alteração",
		ApproveEmailChangeNotMe:       "Não foi você? Use o link de cancelamento enviado no mesmo e-mail e altere sua senha.",
		PasswordCancelsEmailChange:    "Alterar a senha cancela a alteração de e-mail pendente.",
		AccountVerifyHint:             "Este e-mail ainda não foi verificado. Você pode continuar usando a conta, mas a recuperação de senha só funciona depois da confirmação.",
		AccountVerifySent:             "Enviamos um novo link de confirmação para o seu e-mail. Ele vale por 24 horas.",
		EmailDialogTitle:              "Alterar seu e-mail de login?",
		EmailDialogNew:                "Novo e-mail de login:",
		EmailDialogBoth:               "Enviaremos um link para o novo e-mail e outro para o atual. Os dois precisam confirmar.",
		EmailDialogOnlyNew:            "Enviaremos um link de confirmação para o novo e-mail.",
		EmailDialogKeep:               "Até a confirmação, continue entrando com o e-mail atual.",
		EmailDialogExpiry:             "Os links valem por 24 horas. Se expirarem, seu e-mail atual permanece e nada muda.",
		EmailDialogDone:               "Quando a troca for concluída, você entrará com o novo e-mail e suas outras sessões serão encerradas. Se a confirmação final for feita em outro navegador, esta sessão também será encerrada.",
		EmailDialogConfirm:            "Enviar confirmação",
		EmailDialogBack:               "Voltar",
		ResendVerifyLink:              "Não recebeu o e-mail de verificação?",
		ResendVerifyTitle:             "Reenviar link de verificação",
		ResendVerifySubtitle:          "Informe seu identificador de acesso para receber um novo link de confirmação de e-mail.",
		ResendVerifyButton:            "Enviar link de verificação",
		ResendVerifySent:              "Se existir uma conta com verificação pendente para este identificador, enviaremos um novo link de confirmação.",
		ResendVerifyUnavailable:       "O reenvio de verificação de e-mail não está disponível neste domínio.",
		NotificationsLabel:            "Notificações",
		DismissAlertLabel:             "Fechar aviso",
		AvatarSectionHeading:          "Foto de perfil",
		AvatarOptionalBadge:           "Opcional",
		AvatarFormatHint:              "PNG, JPEG ou WebP até 2 MiB · 64 a 4096 px (proporção até 3:1).",
		AvatarChooseButton:            "Escolher foto",
		AvatarChangeButton:            "Alterar foto",
		AvatarSaveButton:              "Salvar foto",
		AvatarRemoveButton:            "Remover foto",
		AvatarClearSelectionButton:    "Desfazer seleção",
		AvatarLoadingSave:             "Salvando foto…",
		AvatarLoadingRemove:           "Removendo foto…",
		AvatarUpdatedSuccess:          "Foto de perfil atualizada com sucesso.",
		AvatarRemovedSuccess:          "Foto de perfil removida.",
		AvatarTooLargeError:           "A foto excede o limite de 2 MiB. Escolha uma imagem menor.",
		AvatarUnsupportedFormatError:  "Formato de imagem não aceito. Envie um arquivo PNG, JPEG ou WebP.",
		AvatarInvalidError:            "Imagem inválida ou corrompida. Use PNG, JPEG ou WebP com lados entre 64 e 4096 px e proporção de até 3:1.",
		AvatarRatioError:              "A proporção da imagem excede 3:1. Escolha uma foto mais próxima do formato quadrado.",
		AvatarDimensionsError:         "Cada lado da imagem deve ter entre 64 e 4096 pixels.",
		AvatarMissingFileError:        "Selecione uma foto antes de salvar.",
		AvatarNotEditableError:        "A foto de perfil é gerenciada pelo administrador e não pode ser alterada aqui.",
		AvatarNotEnabledError:         "O envio de foto de perfil não está habilitado neste domínio.",
		AvatarSelectedStatus:          "Foto selecionada",
		ThemeSwitchToDark:             "Ativar tema escuro",
		ThemeSwitchToLight:            "Ativar tema claro",
		ShowPasswordLabel:             "Mostrar senha",
		HidePasswordLabel:             "Ocultar senha",
		CopyManualKeyLabel:            "Copiar chave manual",
		CopyRecoveryCodesLabel:        "Copiar códigos",
		CopiedLabel:                   "Copiado",
		CopyFailedLabel:               "Falha ao copiar",
		CurrentPasswordIncorrect:      "A senha atual informada está incorreta.",
		ProfileDuplicateFieldError:    "O valor informado para \"%s\" já está em uso em outra conta.",
		AttrErrRequired:               "Preencha o campo obrigatório \"%s\".",
		AttrErrInvalidEmail:           "O campo \"%s\" precisa conter um endereço de e-mail válido.",
		AttrErrInvalidCPF:             "O CPF informado em \"%s\" não é válido.",
		AttrErrInvalidCNPJ:            "O CNPJ informado em \"%s\" não é válido.",
		AttrErrInvalidPhone:           "O campo \"%s\" deve estar no formato internacional com DDI (ex.: +5511999998888).",
		AttrErrInvalidDate:            "O campo \"%s\" deve conter uma data válida (AAAA-MM-DD).",
		AttrErrInvalidDateTime:        "O campo \"%s\" deve conter uma data e hora válidas.",
		AttrErrInvalidInteger:         "O campo \"%s\" deve conter um número inteiro válido.",
		AttrErrInvalidNumber:          "O campo \"%s\" deve conter um número válido.",
		AttrErrInvalidEnum:            "Selecione uma opção válida para o campo \"%s\".",
		AttrErrMinLength:              "O campo \"%s\" deve ter pelo menos %s caracteres.",
		AttrErrMaxLength:              "O campo \"%s\" pode ter no máximo %s caracteres.",
		AttrErrMinValue:               "O campo \"%s\" deve ser maior ou igual a %s.",
		AttrErrMaxValue:               "O campo \"%s\" deve ser menor ou igual a %s.",
		AttrErrPattern:                "O campo \"%s\" não segue o formato esperado.",
		AttrErrProfileTooLarge:        "Os dados do perfil excedem o limite máximo permitido.",
	},
	"en": {
		AuthRequestFailed:             "We couldn't complete your sign-in request. Please try again.",
		InvalidAuthRequest:            "This sign-in request is invalid or has expired. Return to the application and try again.",
		MissingAuthRequest:            "This sign-in link is incomplete. Return to the application and try again.",
		OIDCUnavailable:               "Sign-in is temporarily unavailable. Please try again in a moment.",
		SchemaUnavailable:             "Account fields are temporarily unavailable. Please try again shortly.",
		InvalidForm:                   "Please check the information you entered and try again.",
		InvalidCSRF:                   "This page session expired. Refresh the page and try again.",
		FormUnavailable:               "We couldn't load this form right now. Refresh the page and try again.",
		Lang:                          "en",
		SignInTitle:                   "Sign in",
		SignInSubtitle:                "Access your account securely",
		IdentifierLabel:               "Login identifier",
		PasswordLabel:                 "Password",
		SignInButton:                  "Sign in",
		NoAccountPrompt:               "Don't have an account?",
		RegisterLink:                  "Create account",
		RegisterTitle:                 "Create account",
		RegisterButton:                "Create account",
		HaveAccountPrompt:             "Already have an account?",
		SignInLink:                    "Sign in",
		AccountTitle:                  "My account",
		ProfileHeading:                "Profile details",
		SaveProfileButton:             "Save changes",
		ReauthToChangeIdentifierHint:  "To change your login or recovery e-mail, confirm your current password (and 2FA code, if enabled).",
		PasswordHeading:               "Change password",
		CurrentPasswordLabel:          "Current password",
		NewPasswordLabel:              "New password",
		UpdatePasswordButton:          "Update password",
		SessionsHeading:               "Active sessions",
		CurrentSession:                "current session",
		RevokeSessionButton:           "Revoke",
		LogoutButton:                  "Sign out",
		LogoutAriaLabel:               "Sign out of this session",
		LogoutConfirmTitle:            "Sign out?",
		LogoutConfirmBody:             "An application asked to end your session. If you confirm, you are signed out of this single sign-on session and the applications connected to it.",
		LogoutConfirmButton:           "Sign out",
		LogoutConfirmCancel:           "Stay signed in",
		ErrorTitle:                    "Unable to complete request",
		BackToLogin:                   "Back to sign in",
		SuccessSaved:                  "Changes saved successfully.",
		SuccessPassword:               "Password updated! Other active sessions were signed out for security.",
		InvalidCredentials:            "Incorrect sign-in details. Please check them and try again.",
		RateLimited:                   "Too many recent attempts. Please wait a moment and try again.",
		RegistrationGeneric:           "Unable to complete registration with the details provided. Check your entries or try signing in if you already have an account.",
		WeakPassword:                  "Your password is too short. Use at least the minimum length shown below.",
		ProtectedFieldHint:            "Managed by administrator",
		ConsentTitle:                  "Authorize access",
		ConsentSubtitle:               "Requests access to the following account information:",
		ConsentAllowButton:            "Allow",
		ConsentDenyButton:             "Deny",
		ForgotLink:                    "Forgot password?",
		ForgotTitle:                   "Reset password",
		ForgotSubtitle:                "Enter your login identifier. If an account with a recovery e-mail exists, we will send a link valid for 15 minutes.",
		ForgotButton:                  "Send link",
		ForgotSent:                    "If the details match an account, you will receive an e-mail with instructions shortly.",
		ResetTitle:                    "Choose a new password",
		ResetButton:                   "Reset password",
		ConfirmPasswordLabel:          "Confirm new password",
		ResetInvalid:                  "The reset link is invalid, expired or already used. Request a new link.",
		ResetDone:                     "Password reset successfully! Please sign in with your new password.",
		PasswordMismatch:              "The passwords do not match.",
		VerifyTitle:                   "Confirm e-mail",
		VerifySubtitlePassword:        "Choose your password to confirm your e-mail and activate your account.",
		VerifySubtitleConfirm:         "Confirm your e-mail to unlock access to your account.",
		VerifyButton:                  "Confirm e-mail",
		VerifyPasswordButton:          "Save password and confirm",
		VerifyInvalid:                 "The confirmation link is invalid, expired or already used. Sign in or ask an administrator for a new link.",
		VerifyDone:                    "E-mail confirmed! You can sign in now.",
		VerifySentTitle:               "Check your e-mail",
		VerifySent:                    "We sent a confirmation link to your e-mail. Open it within 24 hours to choose your password and activate your account.",
		EmailNotVerified:              "Your e-mail is not confirmed yet. Open the link we sent or request a new one below.",
		VerifyResendButton:            "Resend confirmation link",
		VerifyResent:                  "If your e-mail is still unconfirmed, a new link has been sent.",
		RevokeAllButton:               "Sign out of all sessions",
		RevokeAllHint:                 "Signs out of every device and application, including this browser.",
		RegistrationDisabled:          "Self-registration is disabled for this realm. Contact an administrator to request an account.",
		ForgotUnavailableTitle:        "Password reset unavailable",
		ForgotUnavailableBody:         "Self-service password reset by e-mail is not enabled or configured for this realm. Contact your administrator for assistance.",
		MFATitle:                      "Two-factor verification",
		MFASubtitle:                   "Enter the 6-digit code from your authenticator app or a recovery code.",
		MFACodeLabel:                  "Verification or recovery code",
		MFACodeHint:                   "Enter 6 digits from your authenticator app (e.g. 123456) or a backup code XXXX-XXXX-XXXX.",
		MFASubmitButton:               "Verify and continue",
		MFAInvalidCode:                "Invalid or expired verification code. Check your authenticator and try again.",
		MFACodeReused:                 "This code was already used. Wait a few seconds for the next code in your app.",
		MFASetupTitle:                 "Set up two-factor authentication",
		MFASetupSubtitle:              "This realm requires two-factor authentication to protect your account.",
		MFAScanQRHint:                 "Scan this QR code with your authenticator app (Google Authenticator, 1Password, Authy, or compatible).",
		MFAManualKeyLabel:             "Manual setup key (Base32)",
		MFAConfirmCodeLabel:           "Generated 6-digit code",
		MFAConfirmButton:              "Confirm and enable 2FA",
		MFARecoveryCodesTitle:         "Single-use recovery codes",
		MFARecoveryCodesHint:          "Save these codes somewhere safe now. They are shown only once and allow sign-in if you lose your authenticator.",
		MFAContinueButton:             "I have saved my codes, continue",
		AccountSubtitle:               "Manage your profile details, password, two-factor authentication, and active sessions.",
		AccountNavLabel:               "Account sections",
		TabProfile:                    "Profile",
		TabSecurity:                   "Password",
		TabMFA:                        "Two-factor (2FA)",
		TabSessions:                   "Sessions",
		MFAStatusActive:               "2FA Enabled",
		MFAStatusInactive:             "2FA Disabled",
		MFAPolicyRequired:             "Required by realm policy",
		MFAEnableButton:               "Set up authenticator app",
		MFADisableButton:              "Disable 2FA",
		MFADisablePasswordLabel:       "Current password to confirm",
		MFAChangeDeviceButton:         "Change device",
		MFAChangeDeviceHint:           "Register a new authenticator app. The current one keeps working until you confirm the new one.",
		MFAChangeDevicePendingNote:    "Device change in progress: your current app keeps working until you confirm a code from the new one.",
		MFARecoveryRemaining:          "Remaining recovery codes",
		MFAInactiveHint:               "Add a second verification step when signing in to your account.",
		MFAEnabledSuccess:             "Two-factor authentication enabled successfully.",
		MFADisabledSuccess:            "Two-factor authentication disabled.",
		PasswordMinHint:               "Minimum length required:",
		SessionMethodPassword:         "Password",
		SessionMethodMFA:              "Password + 2FA",
		SessionExpires:                "Expires",
		SessionIdleExpires:            "Idle timeout",
		SessionSignedIn:               "Signed in",
		NoSessionsText:                "No active sessions found.",
		ActiveSessionsBadge:           "active sessions",
		ActiveSessionSingular:         "active session",
		AccountActiveBadge:            "Active account",
		PasswordSecurityNote:          "Updating your password automatically signs out all other active sessions for security.",
		SkipToContent:                 "Skip to main content",
		EmailVerifiedBadge:            "Verified e-mail",
		MemberSinceLabel:              "Member since",
		ProfileSubtitle:               "Update your personal information shared with connected applications.",
		SecuritySubtitle:              "Keep your password strong and up to date to protect your account.",
		MFASubtitleAccount:            "Add a second layer of protection using an authenticator app.",
		SessionsSubtitle:              "Review where your account is signed in and revoke access you do not recognize.",
		EditableProfileHeading:        "Editable details",
		ManagedProfileHeading:         "Organization-managed details",
		ManagedProfileNote:            "These details are maintained by your realm administrator and cannot be changed here.",
		NoEditableFieldsNote:          "All profile fields are managed by your realm administrator.",
		NoProfileFieldsNote:           "No profile attributes are visible for this account.",
		EmptyFieldValue:               "Not set",
		BooleanYes:                    "Yes",
		BooleanNo:                     "No",
		PasswordGuidelinesHeading:     "Requirements & impact",
		PasswordRuleLength:            "At least",
		PasswordRuleChars:             "characters",
		PasswordRuleSessions:          "Other active sessions will be signed out immediately after the change.",
		PasswordRuleMFAHint:           "Strengthen protection by enabling two-factor authentication (2FA).",
		PasswordRuleMFALink:           "Set up 2FA",
		MFAMethodLabel:                "Active method",
		MFAMethodValue:                "Authenticator app (TOTP)",
		MFAStep1Title:                 "1. Scan the QR code or enter the key",
		MFAStep2Title:                 "2. Confirm the generated code",
		MFAChangeDeviceTitle:          "Change authenticator device",
		MFADisableTitle:               "Disable two-factor authentication",
		MFADisableWarning:             "Removing 2FA lowers your account protection. Enter your current password and a valid code to confirm.",
		MFABenefitApps:                "Works with Google Authenticator, 1Password, Authy, and other TOTP apps.",
		MFABenefitCodes:               "Includes 10 single-use recovery codes for emergencies.",
		MFABenefitSessions:            "Enabling or rotating a device automatically signs out other sessions.",
		MFAStatusBadgeShortOn:         "On",
		MFAStatusBadgeShortOff:        "Off",
		SessionsSummaryCountLabel:     "Active sessions",
		SessionsSummaryAuthLabel:      "Current session signed in with",
		SessionLabelCurrent:           "Current session",
		SessionLabelOther:             "Session",
		DangerZoneHeading:             "Danger zone",
		RevokeAllConfirmButton:        "Confirm and sign out all",
		RevokeSessionSRPrefix:         "session",
		DeleteAccountTitle:            "Delete my account",
		DeleteAccountSummary:          "Permanently removes your data, credentials, and sessions from this realm.",
		DeleteAccountWarning:          "This action cannot be undone. Your profile, credentials, 2FA setup, consents, and all active sessions will be deleted immediately.",
		DeleteAccountConfirmLabel:     "I understand this action is permanent and cannot be undone.",
		DeleteAccountConfirmError:     "Check the confirmation box to proceed with deleting your account.",
		DeleteAccountButton:           "Delete account permanently",
		DeleteAccountDisabled:         "Self-service account deletion is disabled for this realm.",
		AccountDeletedSuccess:         "Your account has been permanently deleted and all sessions have been signed out.",
		LoadingAriaLabel:              "Processing request",
		LoadingDefault:                "Processing…",
		LoadingSignIn:                 "Verifying credentials…",
		LoadingResendVerify:           "Resending link…",
		LoadingMFAVerify:              "Verifying 2FA code…",
		LoadingMFAConfirm:             "Enabling 2FA…",
		LoadingMFAEnroll:              "Preparing 2FA setup…",
		LoadingMFADisable:             "Disabling 2FA…",
		LoadingRegister:               "Creating account…",
		LoadingForgot:                 "Sending link…",
		LoadingReset:                  "Resetting password…",
		LoadingVerify:                 "Confirming e-mail…",
		LoadingConsentAllow:           "Authorizing access…",
		LoadingConsentDeny:            "Denying access…",
		LoadingSaveProfile:            "Saving changes…",
		LoadingUpdatePassword:         "Updating password…",
		LoadingRevokeSession:          "Signing out session…",
		LoadingRevokeAll:              "Signing out all sessions…",
		LoadingDeleteAccount:          "Deleting account…",
		LoadingLogout:                 "Signing out…",
		LoadingRequestEmailChange:     "Requesting change…",
		LoadingCancelEmailChange:      "Cancelling change…",
		LoadingConfirmEmailChange:     "Confirming e-mail…",
		AccountEmailHeading:           "Account e-mail",
		AccountEmailSubtitle:          "Used for sign-in, verification, and security alerts.",
		AccountEmailSubtitleNotLogin:  "Used for password recovery and security alerts.",
		CurrentEmailLabel:             "Current e-mail",
		EmailNotVerifiedBadge:         "Not verified",
		PendingEmailHeading:           "Pending e-mail change",
		PendingEmailLabel:             "Pending new e-mail",
		PendingEmailExpiresLabel:      "Link valid until",
		PendingEmailNotice:            "Confirm the link sent to the new address to complete the change. Your current e-mail stays active for sign-in and recovery until confirmed.",
		PendingEmailResendButton:      "Resend link",
		PendingEmailCancelButton:      "Cancel change",
		ChangeEmailSummary:            "Change e-mail address",
		ChangeEmailHint:               "We will send a confirmation link to the new e-mail and a notice with a cancel option to your current e-mail. Depending on your account security, the current e-mail must approve it as well.",
		NewEmailLabel:                 "New e-mail",
		ChangeEmailSubmitButton:       "Request change",
		EmailChangeUnavailableNote:    "Changing your e-mail requires e-mail delivery to be configured for this realm.",
		EmailChangeRequestedSuccess:   "Request saved! Check your new and current e-mail inboxes to finish confirming.",
		EmailChangeResentSuccess:      "We sent a new confirmation link to each pending address. Previous links are no longer valid.",
		EmailChangeCancelledSuccess:   "E-mail change cancelled. Your current address remains unchanged.",
		EmailChangeConfirmedSuccess:   "All set! Your new e-mail address is confirmed and active.",
		EmailChangeSameError:          "That is already your current e-mail address. Enter a different one.",
		EmailChangeDuplicateError:     "This e-mail address is already in use in this realm.",
		EmailChangeInvalidError:       "Enter a valid e-mail address.",
		EmailChangeCooldownError:      "Please wait a moment before requesting another confirmation link.",
		EmailChangeNotEditableError:   "This account's e-mail is managed by the organization and cannot be changed here.",
		EmailChangeDeliveryError:      "We could not send the confirmation e-mail right now. Please try again shortly.",
		EmailChangeNoPendingError:     "There is no pending e-mail change for this account.",
		ProfileDuplicateError:         "One of the values entered is already registered to another account in this realm.",
		ProfileConflictError:          "Your profile was updated elsewhere. Reload and try again.",
		ProfileValidationError:        "Check the fields you entered and try again.",
		ProfileNotEditableError:       "One or more submitted fields are managed by the organization and cannot be edited.",
		VerifyEmailChangeTitle:        "Confirm new e-mail",
		VerifyEmailChangeSubtitle:     "Confirm below to complete updating your account's e-mail address.",
		VerifyEmailChangeCurrentLabel: "Current e-mail",
		VerifyEmailChangeNewLabel:     "New e-mail",
		VerifyEmailChangeButton:       "Confirm new e-mail",
		VerifyEmailChangeInvalid:      "Confirmation link is invalid, expired, or already used.",
		VerifyEmailChangeDoneLogin:    "Your new e-mail address has been confirmed and verified. Sign in again using your new address.",
		CancelEmailChangeTitle:        "Cancel e-mail change",
		CancelEmailChangeSubtitle:     "If you did not request this change, confirm below to cancel it and keep your current address.",
		CancelEmailChangeButton:       "Cancel pending change",
		CancelEmailChangeDone:         "E-mail change cancelled. Your previous address remains unchanged. If you did not recognize this attempt, we recommend changing your password.",
		CancelEmailChangeInvalid:      "Cancellation link is invalid, expired, or the request is no longer active.",
		EmailChangeAwaitingCurrent:    "New e-mail confirmed. To complete the change, also open the link sent to your current e-mail.",
		EmailChangeAwaitingNew:        "Change approved by your current e-mail. To complete it, also open the link sent to the new e-mail.",
		EmailChangeNoLongerAllowed:    "This change can no longer be completed under the current realm rules. Contact the administrator.",
		EmailChangeTemporaryError:     "We could not complete this right now. Open the same link again in a moment: it is still valid.",
		PendingEmailBothNotice:        "The change completes only after both the new and the current address confirm through the links we sent. Until then, your current e-mail stays active for sign-in and recovery.",
		PendingEmailNewStatus:         "New e-mail",
		PendingEmailCurrentStatus:     "Current e-mail",
		PendingEmailConfirmed:         "Confirmed",
		PendingEmailAwaiting:          "Waiting for confirmation",
		PendingEmailLostAccess:        "No access to your current e-mail? Contact the administrator to change the address.",
		ApproveEmailChangeTitle:       "Approve e-mail change",
		ApproveEmailChangeSubtitle:    "Your account will stop using this address. Approve only if you requested this change.",
		ApproveEmailChangeButton:      "Approve change",
		ApproveEmailChangeNotMe:       "Not you? Use the cancel link sent in the same e-mail and change your password.",
		PasswordCancelsEmailChange:    "Changing your password cancels the pending e-mail change.",
		AccountVerifyHint:             "This e-mail is not verified yet. You can keep using your account, but password recovery only works after you confirm it.",
		AccountVerifySent:             "We sent a new confirmation link to your e-mail. It is valid for 24 hours.",
		EmailDialogTitle:              "Change your sign-in e-mail?",
		EmailDialogNew:                "New sign-in e-mail:",
		EmailDialogBoth:               "We will send a link to the new e-mail and another to the current one. Both must confirm.",
		EmailDialogOnlyNew:            "We will send a confirmation link to the new e-mail.",
		EmailDialogKeep:               "Until it is confirmed, keep signing in with your current e-mail.",
		EmailDialogExpiry:             "The links are valid for 24 hours. If they expire, your current e-mail stays and nothing changes.",
		EmailDialogDone:               "Once the change is complete, you will sign in with the new e-mail and your other sessions will end. If the final confirmation happens in another browser, this session will end too.",
		EmailDialogConfirm:            "Send confirmation",
		EmailDialogBack:               "Back",
		ResendVerifyLink:              "Didn't receive the verification e-mail?",
		ResendVerifyTitle:             "Resend verification link",
		ResendVerifySubtitle:          "Enter your sign-in identifier to receive a new e-mail confirmation link.",
		ResendVerifyButton:            "Send verification link",
		ResendVerifySent:              "If an account with pending verification matches this identifier, we will send a new confirmation link.",
		ResendVerifyUnavailable:       "Verification e-mail resending is not available for this realm.",
		NotificationsLabel:            "Notifications",
		DismissAlertLabel:             "Dismiss notification",
		AvatarSectionHeading:          "Profile photo",
		AvatarOptionalBadge:           "Optional",
		AvatarFormatHint:              "PNG, JPEG, or WebP up to 2 MiB · 64 to 4096 px (aspect ratio up to 3:1).",
		AvatarChooseButton:            "Choose photo",
		AvatarChangeButton:            "Change photo",
		AvatarSaveButton:              "Save photo",
		AvatarRemoveButton:            "Remove photo",
		AvatarClearSelectionButton:    "Clear selection",
		AvatarLoadingSave:             "Saving photo…",
		AvatarLoadingRemove:           "Removing photo…",
		AvatarUpdatedSuccess:          "Profile photo updated successfully.",
		AvatarRemovedSuccess:          "Profile photo removed.",
		AvatarTooLargeError:           "The photo exceeds the 2 MiB limit. Choose a smaller image.",
		AvatarUnsupportedFormatError:  "Unsupported image format. Upload a PNG, JPEG, or WebP file.",
		AvatarInvalidError:            "Invalid or damaged image. Use PNG, JPEG, or WebP between 64 and 4096 px per side with an aspect ratio up to 3:1.",
		AvatarRatioError:              "Image aspect ratio exceeds 3:1. Choose a photo closer to a square.",
		AvatarDimensionsError:         "Each side of the image must be between 64 and 4096 pixels.",
		AvatarMissingFileError:        "Select a photo before saving.",
		AvatarNotEditableError:        "Your profile photo is managed by the administrator and cannot be changed here.",
		AvatarNotEnabledError:         "Profile photo uploads are not enabled for this realm.",
		AvatarSelectedStatus:          "Selected photo",
		ThemeSwitchToDark:             "Switch to dark theme",
		ThemeSwitchToLight:            "Switch to light theme",
		ShowPasswordLabel:             "Show password",
		HidePasswordLabel:             "Hide password",
		CopyManualKeyLabel:            "Copy manual key",
		CopyRecoveryCodesLabel:        "Copy codes",
		CopiedLabel:                   "Copied",
		CopyFailedLabel:               "Copy failed",
		CurrentPasswordIncorrect:      "Your current password is incorrect.",
		ProfileDuplicateFieldError:    "The value entered for \"%s\" is already in use by another account.",
		AttrErrRequired:               "Please fill in the required field \"%s\".",
		AttrErrInvalidEmail:           "\"%s\" must be a valid e-mail address.",
		AttrErrInvalidCPF:             "The CPF entered in \"%s\" is not valid.",
		AttrErrInvalidCNPJ:            "The CNPJ entered in \"%s\" is not valid.",
		AttrErrInvalidPhone:           "\"%s\" must be in international format with country code (e.g. +14155550199).",
		AttrErrInvalidDate:            "\"%s\" must be a valid date (YYYY-MM-DD).",
		AttrErrInvalidDateTime:        "\"%s\" must be a valid date and time.",
		AttrErrInvalidInteger:         "\"%s\" must be a valid whole number.",
		AttrErrInvalidNumber:          "\"%s\" must be a valid number.",
		AttrErrInvalidEnum:            "Select a valid option for \"%s\".",
		AttrErrMinLength:              "\"%s\" must be at least %s characters long.",
		AttrErrMaxLength:              "\"%s\" must be at most %s characters long.",
		AttrErrMinValue:               "\"%s\" must be at least %s.",
		AttrErrMaxValue:               "\"%s\" must be at most %s.",
		AttrErrPattern:                "\"%s\" does not match the expected format.",
		AttrErrProfileTooLarge:        "Profile data exceeds the maximum allowed size.",
	},
}

// LangCookieName persists an explicit language selection in the account portal.
const LangCookieName = "identra_auth_lang"

// NormalizeLocale returns the canonical supported locale ("pt-BR" or "en"), or "" if unsupported.
func NormalizeLocale(raw string) string {
	if m, ok := matchLocale(raw); ok {
		return m.Lang
	}
	return ""
}

// ResolveMessages selects pt-BR or en based on query ?lang=, language cookie, realm default, or Accept-Language.
func ResolveMessages(r *http.Request, realmDefaultLocale string) Messages {
	if q := strings.TrimSpace(r.URL.Query().Get("lang")); q != "" {
		if m, ok := matchLocale(q); ok {
			return m
		}
	}
	if c, err := r.Cookie(LangCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		if m, ok := matchLocale(c.Value); ok {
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

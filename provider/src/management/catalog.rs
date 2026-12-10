use serde::Serialize;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kind {
    Boolean,
    Number,
    Duration,
    Text,
    Url,
    Color,
    Choices,
    List,
    Translations,
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Field {
    pub(super) key: &'static str,
    label: &'static str,
    pub(super) kind: Kind,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub(super) choices: &'static [&'static str],
}

const fn field(key: &'static str, label: &'static str, kind: Kind) -> Field {
    Field {
        key,
        label,
        kind,
        choices: &[],
    }
}

const fn choices(key: &'static str, label: &'static str, values: &'static [&'static str]) -> Field {
    Field {
        key,
        label,
        kind: Kind::Choices,
        choices: values,
    }
}

use Kind::{Boolean, Color, Duration, List, Number, Text, Translations, Url};

pub(super) const LOGIN: &[Field] = &[
    field("allowUsernamePassword", "Anmeldung mit Passwort", Boolean),
    field("allowRegister", "Benutzerregistrierung", Boolean),
    field("allowExternalIdp", "Externe Anmeldeanbieter", Boolean),
    field("forceMfa", "MFA verlangen", Boolean),
    field(
        "forceMfaLocalOnly",
        "MFA nur für lokale Anmeldung verlangen",
        Boolean,
    ),
    choices(
        "passwordlessType",
        "Passkey-Anmeldung",
        &["PASSWORDLESS_TYPE_NOT_ALLOWED", "PASSWORDLESS_TYPE_ALLOWED"],
    ),
    field("hidePasswordReset", "Passwort-Reset ausblenden", Boolean),
    field(
        "ignoreUnknownUsernames",
        "Unbekannte Benutzernamen ignorieren",
        Boolean,
    ),
    field("defaultRedirectUri", "Ausweichziel nach dem Login", Url),
    field("allowDomainDiscovery", "Domänenentdeckung", Boolean),
    field(
        "disableLoginWithEmail",
        "E-Mail-Login deaktivieren",
        Boolean,
    ),
    field(
        "disableLoginWithPhone",
        "Telefon-Login deaktivieren",
        Boolean,
    ),
    field("passwordCheckLifetime", "Passwort-Prüfzeit", Duration),
    field(
        "externalLoginCheckLifetime",
        "Prüfzeit externer Logins",
        Duration,
    ),
    field("mfaInitSkipLifetime", "MFA-Aufschub", Duration),
    field(
        "secondFactorCheckLifetime",
        "Prüfzeit zweiter Faktor",
        Duration,
    ),
    field("multiFactorCheckLifetime", "Prüfzeit MFA", Duration),
];

const PASSWORD: &[Field] = &[
    field("minLength", "Mindestlänge", Number),
    field("hasUppercase", "Großbuchstaben verlangen", Boolean),
    field("hasLowercase", "Kleinbuchstaben verlangen", Boolean),
    field("hasNumber", "Ziffer verlangen", Boolean),
    field("hasSymbol", "Sonderzeichen verlangen", Boolean),
];
const PASSWORD_AGE: &[Field] = &[
    field("maxAgeDays", "Gültigkeit in Tagen", Number),
    field("expireWarnDays", "Vorwarnung in Tagen", Number),
];
const LOCKOUT: &[Field] = &[
    field(
        "maxPasswordAttempts",
        "Passwortversuche bis zur Sperre",
        Number,
    ),
    field("maxOtpAttempts", "OTP-Versuche bis zur Sperre", Number),
];
const DOMAINS: &[Field] = &[
    field(
        "userLoginMustBeDomain",
        "Organisationsdomain an den Login anhängen",
        Boolean,
    ),
    field(
        "validateOrgDomains",
        "Organisationsdomains verifizieren",
        Boolean,
    ),
    field(
        "smtpSenderAddressMatchesInstanceDomain",
        "SMTP-Absender an Instanzdomain binden",
        Boolean,
    ),
];
const LINKS: &[Field] = &[
    field("privacyLink", "Datenschutz", Url),
    field("tosLink", "Nutzungsbedingungen", Url),
    field("helpLink", "Hilfe", Url),
    field("docsLink", "Dokumentation", Url),
    field("supportEmail", "Support-Adresse", Text),
    field("customLink", "Zusätzlicher Link", Url),
    field(
        "customLinkText",
        "Beschriftung des zusätzlichen Links",
        Text,
    ),
];
const BRANDING: &[Field] = &[
    field("primaryColor", "Primärfarbe", Color),
    field("backgroundColor", "Hintergrundfarbe", Color),
    field("warnColor", "Warnfarbe", Color),
    field("fontColor", "Schriftfarbe", Color),
    field("primaryColorDark", "Primärfarbe dunkel", Color),
    field("backgroundColorDark", "Hintergrundfarbe dunkel", Color),
    field("warnColorDark", "Warnfarbe dunkel", Color),
    field("fontColorDark", "Schriftfarbe dunkel", Color),
    field("hideLoginNameSuffix", "Login-Domain ausblenden", Boolean),
    field(
        "disableWatermark",
        "Zitadel-Wasserzeichen ausblenden",
        Boolean,
    ),
    choices(
        "themeMode",
        "Darstellung",
        &[
            "THEME_MODE_UNSPECIFIED",
            "THEME_MODE_AUTO",
            "THEME_MODE_DARK",
            "THEME_MODE_LIGHT",
        ],
    ),
];
const OIDC: &[Field] = &[
    field("accessTokenLifetime", "Gültigkeit Access-Token", Duration),
    field("idTokenLifetime", "Gültigkeit ID-Token", Duration),
    field(
        "refreshTokenIdleExpiration",
        "Leerlauf Refresh-Token",
        Duration,
    ),
    field(
        "refreshTokenExpiration",
        "Gültigkeit Refresh-Token",
        Duration,
    ),
];
const FEATURES: &[Field] = &[
    field(
        "loginDefaultOrg",
        "Login-Einstellungen der Standardorganisation nutzen",
        Boolean,
    ),
    field("loginV2Required", "Login V2 instanzweit verwenden", Boolean),
    field("loginV2BaseUri", "Login-V2-Basis-URI", Url),
    field(
        "oidcSingleV1SessionTermination",
        "Einzelne Login-V1-Sitzung beenden",
        Boolean,
    ),
    field("permissionCheckV2", "Berechtigungsprüfung V2", Boolean),
    field("userSchema", "Benutzerschemas", Boolean),
    field(
        "consoleUseV2UserApi",
        "Benutzer-Api V2 in der Zitadel-Konsole",
        Boolean,
    ),
];
const MESSAGES: &[Field] = &[
    field("title", "Titel", Text),
    field("preHeader", "Vorschautext", Text),
    field("subject", "Betreff", Text),
    field("greeting", "Anrede", Text),
    field("text", "Nachricht", Text),
    field("buttonText", "Schaltfläche", Text),
    field("footerText", "Fußzeile", Text),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Api {
    Policy(&'static str),
    Branding,
    Domain,
    Direct(&'static str, &'static str),
    Oidc,
    Restrictions,
    Features,
    Factors,
    IdpLinks,
    Message,
    LoginTranslation,
    Codes,
    DefaultLanguage,
    DefaultOrganization,
    Smtp,
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Group {
    pub(super) id: &'static str,
    pub(super) title: &'static str,
    pub(super) instance_only: bool,
    pub(super) locale: bool,
    pub(super) variants: &'static [Variant],
    #[serde(skip)]
    pub(super) fields: &'static [Field],
    #[serde(skip)]
    pub(super) api: Api,
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct Variant {
    pub(super) id: &'static str,
    label: &'static str,
    #[serde(skip)]
    pub(super) upstream: &'static str,
}

const fn variant(id: &'static str, label: &'static str, upstream: &'static str) -> Variant {
    Variant {
        id,
        label,
        upstream,
    }
}

const NOTICE_TYPES: &[Variant] = &[
    variant("init", "Konto einrichten", "init"),
    variant("verifyemail", "E-Mail bestätigen", "verifyemail"),
    variant("passwordreset", "Passwort zurücksetzen", "passwordreset"),
    variant("invite_user", "Einladung", "invite_user"),
    variant("password_change", "Passwortänderung", "password_change"),
    variant(
        "passwordless_registration",
        "Passkey einrichten",
        "passwordless_registration",
    ),
    variant("domainclaimed", "Domain beansprucht", "domainclaimed"),
    variant("verifyemailotp", "Anmeldecode per E-Mail", "verifyemailotp"),
    variant("verifyphone", "Telefon verifizieren", "verifyphone"),
    variant("verifysmsotp", "Anmeldecode per SMS", "verifysmsotp"),
];
const CODE_TYPES: &[Variant] = &[
    variant(
        "init",
        "Konto einrichten",
        "SECRET_GENERATOR_TYPE_INIT_CODE",
    ),
    variant(
        "email",
        "E-Mail bestätigen",
        "SECRET_GENERATOR_TYPE_VERIFY_EMAIL_CODE",
    ),
    variant(
        "phone",
        "Telefon bestätigen",
        "SECRET_GENERATOR_TYPE_VERIFY_PHONE_CODE",
    ),
    variant(
        "password",
        "Passwort zurücksetzen",
        "SECRET_GENERATOR_TYPE_PASSWORD_RESET_CODE",
    ),
    variant(
        "passkey",
        "Passkey einrichten",
        "SECRET_GENERATOR_TYPE_PASSWORDLESS_INIT_CODE",
    ),
    variant(
        "app",
        "Anwendungsgeheimnis",
        "SECRET_GENERATOR_TYPE_APP_SECRET",
    ),
    variant("sms", "SMS-OTP", "SECRET_GENERATOR_TYPE_OTP_SMS"),
    variant("email-otp", "E-Mail-OTP", "SECRET_GENERATOR_TYPE_OTP_EMAIL"),
    variant("invite", "Einladung", "SECRET_GENERATOR_TYPE_INVITE_CODE"),
];

const fn group(
    id: &'static str,
    title: &'static str,
    instance_only: bool,
    api: Api,
    fields: &'static [Field],
) -> Group {
    Group {
        id,
        title,
        instance_only,
        locale: false,
        variants: &[],
        fields,
        api,
    }
}

pub(super) const GROUPS: &[Group] = &[
    group(
        "login",
        "Anmeldung und Sitzungen",
        false,
        Api::Policy("login"),
        LOGIN,
    ),
    group(
        "factors",
        "Anmeldefaktoren",
        false,
        Api::Factors,
        &[
            field("secondFactors", "Zweite Faktoren", List),
            field("multiFactors", "Mehrfaktor-Methoden", List),
        ],
    ),
    group(
        "identity-providers",
        "Zugewiesene Anmeldeanbieter",
        false,
        Api::IdpLinks,
        &[field(
            "identityProviders",
            "Anbieter (instance:ID oder organization:ID)",
            List,
        )],
    ),
    group(
        "password",
        "Passwortregeln",
        false,
        Api::Policy("password/complexity"),
        PASSWORD,
    ),
    group(
        "password-age",
        "Passwortalter",
        false,
        Api::Policy("password/age"),
        PASSWORD_AGE,
    ),
    group(
        "lockout",
        "Kontosperre",
        false,
        Api::Policy("lockout"),
        LOCKOUT,
    ),
    group("domains", "Domain-Richtlinien", false, Api::Domain, DOMAINS),
    group(
        "links",
        "Externe Links",
        false,
        Api::Policy("privacy"),
        LINKS,
    ),
    group(
        "notifications",
        "Benachrichtigungsregeln",
        false,
        Api::Policy("notification"),
        &[field(
            "passwordChange",
            "Nach Passwortänderung benachrichtigen",
            Boolean,
        )],
    ),
    group(
        "smtp",
        "SMTP-Absender",
        true,
        Api::Smtp,
        &[
            field("senderName", "Absendername", Text),
            field("senderAddress", "Absenderadresse", Text),
            field("replyToAddress", "Antwortadresse", Text),
            field("description", "Anbieterbezeichnung", Text),
        ],
    ),
    group(
        "branding",
        "Branding und Farben",
        false,
        Api::Branding,
        BRANDING,
    ),
    Group {
        locale: true,
        variants: NOTICE_TYPES,
        ..group(
            "messages",
            "Nachrichtentexte",
            false,
            Api::Message,
            MESSAGES,
        )
    },
    Group {
        locale: true,
        ..group(
            "login-texts",
            "Login-V2-Texte",
            false,
            Api::LoginTranslation,
            &[field(
                "translations",
                "Überschreibungen für diese Sprache",
                Translations,
            )],
        )
    },
    group("tokens", "OIDC-Tokenlaufzeiten", true, Api::Oidc, OIDC),
    group(
        "security",
        "Instanzsicherheit",
        true,
        Api::Direct("policies/security", "policy"),
        &[
            field(
                "enableIframeEmbedding",
                "Einbettung in Frames erlauben",
                Boolean,
            ),
            field("allowedOrigins", "Erlaubte Frame-Ursprünge", List),
            field(
                "enableImpersonation",
                "Impersonation für berechtigte Rollen erlauben",
                Boolean,
            ),
        ],
    ),
    group(
        "restrictions",
        "Registrierung und Sprachen",
        true,
        Api::Restrictions,
        &[
            field(
                "disallowPublicOrgRegistration",
                "Öffentliche Organisationsregistrierung sperren",
                Boolean,
            ),
            field("allowedLanguages", "Erlaubte Sprachen", List),
        ],
    ),
    group(
        "default-language",
        "Standardsprache",
        true,
        Api::DefaultLanguage,
        &[field("language", "Sprache", Text)],
    ),
    group(
        "default-organization",
        "Standardorganisation",
        true,
        Api::DefaultOrganization,
        &[field("organization", "Organisation", Text)],
    ),
    group(
        "features",
        "Instanzfunktionen",
        true,
        Api::Features,
        FEATURES,
    ),
    Group {
        variants: CODE_TYPES,
        ..group(
            "codes",
            "Einmalcodes und Ablauf",
            true,
            Api::Codes,
            &[
                field("length", "Codelänge", Number),
                field("expiry", "Gültigkeit", Duration),
                field("includeLowerLetters", "Kleinbuchstaben", Boolean),
                field("includeUpperLetters", "Großbuchstaben", Boolean),
                field("includeDigits", "Ziffern", Boolean),
                field("includeSymbols", "Sonderzeichen", Boolean),
            ],
        )
    },
];

const SMS_FIELDS: &[Field] = &[field("text", "SMS-Text", Text)];

pub(super) fn fields(group: &Group, variant: Option<&Variant>) -> &'static [Field] {
    if group.api == Api::Message && variant.is_some_and(|item| item.id == "verifysmsotp") {
        SMS_FIELDS
    } else {
        group.fields
    }
}

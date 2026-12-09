// Per-file ceiling — a backstop against a pathological file flooding output, NOT
// a feature. Benchmarking showed even a 1000-cap hid real secrets: one CredData
// file holds 2,865 keys. Raised to 10000 so no realistic file is truncated (recall
// 41% -> 55%, past gitleaks). A file with more secrets than this is itself the
// finding. Still bounded by the 1 MB file-size limit above.
const MAX_FINDINGS_PER_FILE = 10000;
const ENTROPY_THRESHOLD = 4.5;
const MIN_ENTROPY_LENGTH = 8;
const MOVE_TO_ENV = "Move to environment variables or a secrets manager before prompting";
const PREFER_SHORT_LIVED = "Non-expiring credential in agent reach — move it to a secrets manager and prefer a short-lived, rotated credential";
// ─── Layer 1: Known Provider Prefixes ────────────────────────────
const PROVIDER_PREFIXES = [
    { id: "aws-access-key", label: "AWS Access Key", pattern: /(?:AKIA|ASIA)[0-9A-Z]{16}/ },
    { id: "github-token", label: "GitHub Token", pattern: /gh[porsut]_[a-zA-Z0-9]{36}/ },
    // Only sk_ (secret) and rk_ (restricted) are secrets; pk_ (publishable) is
    // public by design — Stripe ships it in client-side code — so it is NOT flagged.
    { id: "stripe-key", label: "Stripe Key", pattern: /[sr]k_live_[a-zA-Z0-9]{24,}/ },
    { id: "google-api-key", label: "Google API Key", pattern: /AIza[0-9A-Za-z\-_]{35}/ },
    // Real Slack tokens are xox?-<digits>-… — require a digit-led body so doc stubs
    // like `xoxp-new-...` / `xoxp-your-token` (alphabetic) don't match.
    { id: "slack-token", label: "Slack Token", pattern: /xox[bpras]-\d[a-zA-Z0-9-]{9,}/ },
    { id: "openai-key", label: "OpenAI API Key", pattern: /sk-proj-[A-Za-z0-9]{20,}/ },
    { id: "gitlab-token", label: "GitLab Token", pattern: /glpat-[A-Za-z0-9_-]{20,}/ },
    { id: "npm-token", label: "npm Token", pattern: /npm_[A-Za-z0-9]{36}/ },
    {
        id: "private-key-block",
        label: "Private Key",
        pattern: /-----BEGIN[A-Z ]*PRIVATE KEY-----/,
    },
    // JSON Web Token: header.payload.signature, header & payload base64url of JSON
    // starting `{"` → `eyJ`. The `eyJ…eyJ…` double structure is essentially unique
    // to JWTs, so this is high-precision and catches bare tokens and `Bearer eyJ…`
    // (which the quoted-string entropy layer never sees).
    {
        id: "jwt",
        label: "JSON Web Token",
        pattern: /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}/,
    },
    // PASETO token: v1–v4 . local|public . payload — a distinctive prefix no other
    // format shares. gitleaks catches 0% of these.
    { id: "paseto", label: "PASETO Token", pattern: /\bv[1-4]\.(local|public)\.[A-Za-z0-9_-]{10,}/ },
    // PASERK key: k1–k4 . <type> . data (type ∈ local/public/secret/seal/lid/sid/pid
    // and -wrap/-pw variants). Dedicated rule so it never depends on the entropy layer
    // (the dotted-identifier noise filter would otherwise skip `k3.secret.…`).
    // gitleaks catches 0% of these.
    {
        id: "paserk",
        label: "PASERK Key",
        // k{v}.{type}[-wrap|-pw].[<algo>.]<data> — the -wrap/-pw variants add an
        // algorithm segment (k4.local-wrap.pie.<data>), so allow one optional segment.
        pattern: /\bk[1-4]\.(local|public|secret|seal|lid|sid|pid)(-(wrap|pw))?\.(?:[a-z0-9]+\.)?[A-Za-z0-9_-]{16,}/,
    },
    // NATS NKEY seed: `S` (seed) + role letter (U/A/O/N/C) + base32, 56 more chars.
    { id: "nkey-seed", label: "NATS NKEY Seed", pattern: /\bS[AOUNC][A-Z2-7]{48,}\b/ },
    // ── Ported provider formats (patterns adapted from gitleaks, MIT-licensed). ──
    // Only vendors whose credentials carry a DISTINCTIVE prefix are included, so these
    // stay false-positive-free without needing keyword context. (Bare-hex providers
    // like Datadog/Okta/Heroku are left to the keyword+entropy layers.)
    {
        id: "github-fine-grained-pat",
        label: "GitHub Fine-grained PAT",
        pattern: /github_pat_[0-9a-zA-Z_]{80,}/,
    },
    {
        id: "openai-key",
        label: "OpenAI API Key",
        pattern: /sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}/,
    },
    { id: "anthropic-key", label: "Anthropic API Key", pattern: /sk-ant-[A-Za-z0-9_-]{30,}/ },
    { id: "huggingface-token", label: "Hugging Face Token", pattern: /hf_[A-Za-z0-9]{34,}/ },
    { id: "twilio-key", label: "Twilio API Key", pattern: /\bSK[0-9a-f]{32}\b/ },
    {
        id: "sendgrid-key",
        label: "SendGrid API Key",
        pattern: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/,
    },
    { id: "shopify-token", label: "Shopify Token", pattern: /shp(at|ca|pa|ss)_[a-fA-F0-9]{32}/ },
    { id: "mailgun-key", label: "Mailgun API Key", pattern: /\bkey-[0-9a-f]{32}\b/ },
    { id: "mailchimp-key", label: "Mailchimp API Key", pattern: /\b[0-9a-f]{32}-us[0-9]{1,2}\b/ },
    { id: "square-token", label: "Square Access Token", pattern: /sq0(atp|csp)-[0-9A-Za-z_-]{22,}/ },
    { id: "digitalocean-token", label: "DigitalOcean Token", pattern: /do[opr]_v1_[a-f0-9]{64}/ },
    { id: "pypi-token", label: "PyPI Upload Token", pattern: /pypi-AgEIcHlwaS[A-Za-z0-9_-]{50,}/ },
    { id: "postman-key", label: "Postman API Key", pattern: /PMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}/ },
    { id: "linear-key", label: "Linear API Key", pattern: /lin_api_[0-9a-zA-Z]{40}/ },
    { id: "notion-token", label: "Notion Integration Token", pattern: /ntn_[0-9A-Za-z]{36,}/ },
    { id: "figma-token", label: "Figma Token", pattern: /figd_[0-9A-Za-z_-]{40,}/ },
    { id: "databricks-token", label: "Databricks Token", pattern: /\bdapi[0-9a-f]{32,}/ },
    {
        id: "discord-webhook",
        label: "Discord Webhook",
        pattern: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+/,
    },
    {
        id: "telegram-bot-token",
        label: "Telegram Bot Token",
        pattern: /\b[0-9]{8,10}:AA[A-Za-z0-9_-]{32,}/,
    },
    {
        id: "slack-webhook",
        label: "Slack Webhook",
        pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9]+\/B[A-Za-z0-9]+\/[A-Za-z0-9]+/,
    },
    { id: "newrelic-key", label: "New Relic API Key", pattern: /NRAK-[A-Z0-9]{27}/ },
    {
        id: "grafana-sa-token",
        label: "Grafana Service Account Token",
        pattern: /glsa_[A-Za-z0-9]{32}_[a-fA-F0-9]{8}/,
    },
    { id: "grafana-cloud-token", label: "Grafana Cloud Token", pattern: /glc_[A-Za-z0-9+/=_-]{32,}/ },
    { id: "vault-token", label: "HashiCorp Vault Token", pattern: /\bhv[sb]\.[A-Za-z0-9_-]{24,}/ },
    { id: "atlassian-token", label: "Atlassian API Token", pattern: /ATATT3[A-Za-z0-9_\-=]{100,}/ },
    { id: "doppler-token", label: "Doppler Token", pattern: /dp\.pt\.[A-Za-z0-9]{40,}/ },
    { id: "sentry-token", label: "Sentry Auth Token", pattern: /sntry[su]_[A-Za-z0-9+/=._-]{40,}/ },
    { id: "supabase-token", label: "Supabase Service Key", pattern: /\bsbp_[a-f0-9]{40}\b/ },
    {
        id: "planetscale-token",
        label: "PlanetScale Token",
        pattern: /pscale_(tkn|pw)_[A-Za-z0-9_-]{32,}/,
    },
    { id: "dropbox-token", label: "Dropbox Token", pattern: /\bsl\.[A-Za-z0-9_-]{130,}/ },
    { id: "age-secret-key", label: "age Secret Key", pattern: /AGE-SECRET-KEY-1[0-9A-Z]{58}/ },
    { id: "rubygems-key", label: "RubyGems API Key", pattern: /rubygems_[0-9a-f]{48}/ },
    { id: "flyio-token", label: "Fly.io Token", pattern: /\bfo1_[A-Za-z0-9_-]{40,}/ },
    {
        id: "terraform-cloud-token",
        label: "Terraform Cloud Token",
        pattern: /[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,}/,
    },
    { id: "clojars-token", label: "Clojars Token", pattern: /CLOJARS_[0-9a-z]{60}/ },
    {
        id: "plaid-token",
        label: "Plaid Access Token",
        pattern: /access-(sandbox|development|production)-[0-9a-f]{8}-[0-9a-f-]{27}/,
    },
    { id: "prefect-key", label: "Prefect API Key", pattern: /pnu_[0-9a-zA-Z]{36}/ },
    {
        id: "brevo-key",
        label: "Brevo (Sendinblue) Key",
        pattern: /xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}/,
    },
    { id: "typeform-token", label: "Typeform Token", pattern: /tfp_[A-Za-z0-9_-]{40,}/ },
    {
        id: "duffel-token",
        label: "Duffel API Token",
        pattern: /duffel_(test|live)_[A-Za-z0-9_-]{40,}/,
    },
    { id: "easypost-key", label: "EasyPost API Key", pattern: /\bEZ[AT]K[A-Za-z0-9]{50,}/ },
];
// ─── Layer 2: Keyword + Assignment ───────────────────────────────
// Quoted values — works in any language. Bare `key` catches app_key/encryption_key/
// signing_key/appKey (missed before); English `-key` words (monkey, hockey) and
// public keys are filtered after the match by isEnglishKeyWord / isPublicKeyField.
// The optional closing quote after the keyword matches JSON (`"token": "…"`) — a
// big gap, since JSON quotes the key and `token:` never followed `"token"`.
// Group 1 captures the FULL key identifier (trailing \w* too) so it can be tokenized and
// matched whole-word by keyNameKind — e.g. `tokenizer`, `monkey`, `standard_inchi_key` are
// captured whole, then rejected because no secret word is a standalone token.
const KEYWORD_PATTERN = /\b(\w*(?:password|passwd|pwd|pass|secret|token|api_key|apikey|auth_key|private_key|access_key|secret_key|key|salt|oauth_signature|oauth_nonce|oauth_verifier|conn_str|connection_string)\w*)["'`]?\s*[:=]>?\s*["'`]([^"'`\n]{1,200})["'`]/i;
// Unquoted values — for YAML, .properties, .ini, .env, TOML, config files
const KEYWORD_UNQUOTED_PATTERN = /\b(\w*(?:password|passwd|pwd|pass|secret|token|api_key|apikey|auth_key|private_key|access_key|secret_key|key|salt|oauth_signature|oauth_nonce|oauth_verifier|conn_str|connection_string)\w*)["'`]?\s*[:=]\s*(\S+)\s*$/i;
// ─── Whole-word key-name classification (replaces glued-substring matching) ──────────────
// Tokenize a key identifier (snake / kebab / dotted / camelCase / digit boundaries) and
// decide whether it NAMES a secret. A strong secret word as a standalone token → "strong".
// A bare `key` token → "key" (weak: the value must be token-shaped, judged by the caller).
// Anything else (monkey, tokenizer, standard_inchi_key's non-key tokens) → null (not a secret).
const STRONG_SECRET_WORDS = new Set([
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "salt",
    "oauthsignature",
    "oauthnonce",
    "oauthverifier",
    "connectionstring",
    "connstr",
]);
// A `key` token is a strong secret only when a credential qualifier precedes it (api_key,
// private_key, secret_key, access_key, auth_key, …) — bare `key` is weak.
const KEY_QUALIFIERS = new Set([
    "api",
    "access",
    "secret",
    "private",
    "priv",
    "auth",
    "client",
    "consumer",
    "encryption",
    "enc",
    "signing",
    "sign",
    "session",
    "app",
    "aws",
    "gpg",
    "ssh",
]);
function tokenizeKeyName(name) {
    return name
        .replace(/([a-z0-9])([A-Z])/g, "$1 $2") // camelCase → words
        .split(/[^A-Za-z]+/) // split on _ - . digits and other non-letters
        .filter(Boolean)
        .map((w) => w.toLowerCase());
}
function keyNameKind(name) {
    const tokens = tokenizeKeyName(name);
    if (tokens.some((t) => STRONG_SECRET_WORDS.has(t)) || STRONG_SECRET_WORDS.has(tokens.join("")))
        return "strong";
    const ki = tokens.indexOf("key");
    if (ki >= 0)
        return ki > 0 && KEY_QUALIFIERS.has(tokens[ki - 1]) ? "strong" : "key";
    return null;
}
/** A value is token-shaped enough to justify a bare-`key` field: long + random + contains a
 *  digit + no path/space chars and not a dotted-identifier path. So `home.title`, `shift+enter`,
 *  an InChIKey (no digit), and file paths don't qualify, but a high-entropy value that merely
 *  contains a dot (`a1b2.c3d4e5f6…`) still does. */
function isTokenShapedValue(value) {
    const v = value.trim();
    if (/[/\s]/.test(v))
        return false; // paths, prose
    if (isDottedIdentifierValue(v))
        return false; // home.title, app.module.name
    if (v.length < 16)
        return false;
    return /\d/.test(v) && looksRandom(v);
}
// A value that spells out the field's OWN name is a label/placeholder, not a credential:
// `ForgotPassword = "forgot-password"` (a route constant echoing the field), `password:
// "hashed_password"` / `reset_password` (the field name + a word modifier), `token:
// "your_api_token"`. Password/secret fields are otherwise exempt from the word/echo guards (a
// real password can be a weak word), so these slip through — this closes that gap WITHOUT
// catching a value that merely contains a generic credential word unrelated to the field
// (`jwt_secret: "my-super-secret-key"` doesn't contain `jwtsecret`, so it still fires). A digit in
// the value means token-shaped, not a plain label, so `password: "hunter2"` still fires.
function isSelfReferentialFieldValue(keyName, value) {
    if (/\d/.test(value))
        return false;
    const norm = (s) => s.toLowerCase().replace(/[^a-z]/g, "");
    const k = norm(keyName);
    const v = norm(value);
    if (k.length < 3 || v.length < 3)
        return false;
    return v.includes(k);
}
const UNQUOTED_VALUE_LANGUAGES = new Set([
    "yaml",
    "properties",
    "ini",
    "toml",
    "dotenv",
    "plaintext",
    "shellscript",
    "dockerfile",
    "ansible",
    "spring-boot-properties-yaml",
    "home-assistant",
    "cloudformation",
    "conf",
]);
const PLACEHOLDER_PATTERNS = [
    /^$/,
    /^(changeme|change_me|changeit|example|test|dummy|fake|xxx|placeholder|none|null|undefined)$/i,
    // Trivial default values (MYSQL_ROOT_PASSWORD: root) — defaults, not secrets.
    /^(root|admin|administrator|guest|user|username|default|password|secret|enabled?)$/i,
    /^(TODO|FIXME|CHANGEME|REPLACE_ME)/i,
    /^your[-_]/i,
    /^<.*>$/,
    /^\$\{/,
    /^process\.env\b/,
    /^os\.environ\b/,
    /^ENV\[/,
    /^%\w+%$/,
    /^System\.getenv\b/,
    /^\.\.\./,
    // Templating placeholders: {{var}} / {{${name}}} (mustache/handlebars), ${var}, <%= %>
    /^\{\{.*\}\}$/,
    /^<%=?.*%>$/,
    // Obvious example literals: "oauth2-token-here", "api-key-goes-here", "token_here"
    /[-_](here|goes[-_]here)$/i,
    // GitHub Actions permission values (id-token: write / read / none), not secrets
    /^(read|write)$/i,
    // Boolean / flag values on a secret-named field (revoke_access_token: true) are
    // config switches, not credentials.
    /^(true|false|yes|no|on|off|enabled?|disabled?)$/i,
    // A plain integer (token_ttl: 3600, max_retries: 5) is config, never a secret.
    /^\d+$/,
    // A masked value ('password': '********') — a redaction, not a secret.
    /^[*•●∗•●]{3,}$/,
    // A version / semver range (package.json deps: "getpass": "^0.1.1", "~2.2.1",
    // ">=1.0.0", "1.2.3") — a dependency spec on a *pass/*key-named package, not a
    // secret. The optional `<protocol>:` prefix matches yarn-lock specs (npm:^7.0.3).
    /^([a-z][\w.+-]*:)?[~^>=<\s]*v?\d+\.\d+(\.\d+)?([-+.][\w.]+)?$/i,
    // A __WRAPPED__ placeholder — test snapshots / codegen (__ExclusiveStartStreamName__).
    /^__\w+__$/,
];
function isPlaceholder(value) {
    return isDocumentedExample(value) || PLACEHOLDER_PATTERNS.some((p) => p.test(value.trim()));
}
// A provider-shaped token (xoxp-…, ghp_…, sk-…) whose body is an obvious placeholder:
// all x's/dots/asterisks, or carrying a doc-example word (your-, example, token, here,
// redacted, <…>). Real tokens are random and carry none of these — so this only clears
// doc/README samples, not live keys.
function isPlaceholderToken(token) {
    const body = token.replace(/^[A-Za-z]{1,6}[-_]/, ""); // drop the provider prefix (xoxp-, ghp_, sk-)
    return (/^x{3,}$/i.test(body) ||
        /^[.·*•]+$/.test(body) ||
        /^(.)\1{5,}$/.test(body) || // a body that is one character repeated — ghp_aaaa…, sk_0000… (doc filler)
        /^<.*>$/.test(token) ||
        /\.{3}|…/.test(token) || // elided doc example: `xoxp-new-...`, `ghp_…` — never a live token
        /(?:^|[-_])(?:your|example|placeholder|dummy|sample|redacted|here|xxxx+)(?:$|[-_])/i.test(token) ||
        /[-_]token(?:[-_]here)?$/i.test(token));
}
// Famous PUBLIC documentation examples that every scanner sees and that carry zero secret value —
// they appear verbatim in AWS/Google/jwt.io docs and countless READMEs. Allow-listed so a skill
// that quotes them in its own docs isn't blocked as if it leaked a live key. Each is either an
// exact well-known string or a documented shape no real credential takes.
// EXACT-VALUE allowlist: only these literal strings are exempt — a value that merely *resembles*
// an example (e.g. a real key that happens to end in "EXAMPLE") is NOT exempt and still fires.
const KNOWN_EXAMPLE_SECRETS = new Set([
    "1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms", // Google Sheets API quickstart sample sheet id
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", // AWS docs example SECRET access key
    "AKIAIOSFODNN7EXAMPLE", // AWS docs example access key id
    "ASIAIOSFODNN7EXAMPLE", // AWS docs example session (STS) key id
    "AKIAI44QH8DHBEXAMPLE", // AWS IAM user-guide variant
]);
// The jwt.io / RFC 7519 canonical demo token: the standard HS256 header AND the exact sample
// payload (sub "1234567890", optionally name "John Doe"). Matched by header+payload (not the whole
// token) so a re-signed copy is still recognised — a JWT with ANY other payload still fires.
const JWT_IO_SAMPLE = /^eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.(?:eyJzdWIiOiIxMjM0NTY3ODkwIn0|eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ)\./;
function isDocumentedExample(value) {
    const v = value.trim();
    return KNOWN_EXAMPLE_SECRETS.has(v) || JWT_IO_SAMPLE.test(v);
}
// ─── Layer 4: Connection Strings ─────────────────────────────────
// A connection string is only a *secret* if it actually embeds credentials —
// `://user:pass@host` or a `password=`/`pwd=` query param. A bare
// `jdbc:postgresql://host:5432/db` (Spring's `spring.datasource.url`, etc.) is
// just a host reference, not a credential.
const CONN_CREDS = /:\/\/[^\s/@]*:[^\s/@]+@|[?&](password|passwd|pwd)=[^&\s]+/i;
const CONNECTION_STRING_PATTERNS = [
    {
        id: "connection-string-uri",
        label: "Connection String",
        pattern: /\b(mongodb|postgres|postgresql|mysql|redis|amqp|mssql)\+?\w*:\/\/[^\s"'`]{5,}/i,
        requiresCreds: true,
    },
    {
        id: "connection-string-jdbc",
        label: "JDBC Connection String",
        pattern: /\bjdbc:(postgresql|mysql|sqlserver|oracle):\/\/[^\s"'`]{5,}/i,
        requiresCreds: true,
    },
    {
        id: "connection-string-dotnet",
        label: ".NET Connection String",
        pattern: /Server\s*=\s*[^;]+;.*Password\s*=\s*[^;]+/i,
    },
    {
        // Credentials embedded directly in a URL: scheme://user:password@host
        // (http(s), ftp, redis, amqp, …). Not covered by isNonSecretValue's URL skip
        // because that skip only fires in the entropy layer, which runs later.
        id: "url-embedded-credentials",
        label: "Credentials in URL",
        // Group 1 = the password portion, so we can skip variable interpolations
        // (e.g. https://x-access-token:${GH_TOKEN}@github.com — the standard GitHub
        // Actions idiom, where the "password" is injected from a secret, not literal).
        pattern: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:([^\s:/@]+)@[^\s/]+/i,
    },
];
// A credential value that is actually a variable/interpolation, not a literal:
// ${VAR}, $VAR, {{var}}, %VAR%, <...>. Common in CI/templated configs.
function isInterpolation(value) {
    return /^[$%{<]/.test(value) || /\$\{|\{\{/.test(value);
}
// Extract the password from a matched connection string, so the placeholder/interpolation skip
// applies to every form — not just `url-embedded-credentials` (whose group 1 is the password).
// `connection-string-uri`/`-jdbc` capture the scheme in group 1, so pull the password from the
// `://user:PASSWORD@` segment; `-dotnet` uses `Password=…;`.
function connStringPassword(id, match) {
    if (id === "url-embedded-credentials")
        return match[1] ?? null;
    if (id === "connection-string-dotnet") {
        const m = /password\s*=\s*([^;]+)/i.exec(match[0]);
        return m ? m[1].trim() : null;
    }
    const m = /:\/\/[^\s:/@]+:([^\s:/@]+)@/.exec(match[0]);
    return m ? m[1] : null;
}
// ─── Layer 5: Context Filtering ──────────────────────────────────
const COMMENT_LINE = /^\s*(\/\/|#|\/\*|\*\/?\s|\*\s|<!--|--\s|%\s|;\s)/;
// In config formats (.npmrc, .ini, .properties, .env, YAML, TOML) a leading "//"
// is NOT a comment — e.g. `.npmrc` auth lines start with `//registry.npmjs.org/…`.
// Only "#" and ";" are comments there, so treating "//" as one hid real secrets.
const CONFIG_COMMENT_LINE = /^\s*[#;]/;
// In Markdown/prose, a leading "#" is a heading (and "//"/";" are not comments),
// so only real HTML comments count — otherwise a secret on a heading line is missed.
const MARKDOWN_COMMENT_LINE = /^\s*<!--/;
const TEST_FILE_PATTERN = /\.(test|spec)\.(ts|tsx|js|jsx)$|__tests__\//;
function isConfigFilePath(path, languageId) {
    return (UNQUOTED_VALUE_LANGUAGES.has(languageId) ||
        /\.(ya?ml|properties|ini|toml|env|cfg|conf)$/i.test(path) ||
        /(^|\/)\.(npmrc|netrc|git-credentials)$/i.test(path));
}
function isMarkdownFile(path, languageId) {
    return languageId === "markdown" || /\.(md|markdown|mdx)$/i.test(path);
}
/** The comment style differs by file type; picking the wrong one either misses
 *  secrets (treating a heading/URL as a comment) or scans noise. */
function commentPatternFor(path, languageId) {
    if (isMarkdownFile(path, languageId))
        return MARKDOWN_COMMENT_LINE;
    if (isConfigFilePath(path, languageId))
        return CONFIG_COMMENT_LINE;
    return COMMENT_LINE;
}
function shouldSkipLine(line, commentPattern) {
    return commentPattern.test(line);
}
// Files larger than this are skipped entirely (returns no findings). Raised from
// 100 KB to 1 MB after the CredData benchmark showed the old cap silently hid ~32%
// of real secrets — it now matches the vet CLI's own 1 MB byte cap, so a file the
// CLI reads is a file the scanner actually scans. Callers that skip a file for
// size MUST surface that (a silent skip reads as "clean", which is false).
const MAX_SCAN_CHARS = 1_000_000;
function shouldSkipFile(path, contentLength) {
    if (contentLength > MAX_SCAN_CHARS)
        return true;
    if (TEST_FILE_PATTERN.test(path))
        return true;
    return false;
}
// Generated / asset files are full of long high-entropy, non-secret tokens
// (SVG path & style data, minified bundles, source maps, lockfile hashes). The
// entropy layer is meaningless there, so skip it for these — the keyword and
// provider layers still run (a real key pasted into any file is still caught).
const ENTROPY_SKIP_FILE = /\.(svg|map|html?|classpath|project|iml)$|\.min\.(js|css)$|(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.ya?ml)$|(^|\/)\.idea\/|(^|\/)\.settings\//i;
function skipEntropyForFile(path) {
    return ENTROPY_SKIP_FILE.test(path);
}
// A URL, absolute path, or version number assigned to a credential field — a
// reference, not a literal secret. Unlike the bare-word part of the field-echo
// guard, this applies to password fields too (a password is never a URL/path).
function isUrlPathVersionValue(value) {
    const v = value.trim();
    return /^https?:\/\//.test(v) || /^\/[\w-]/.test(v) || /^\d+(\.\d+)*$/.test(v);
}
// A keyword value that is a bare alphabetic word (no digits/symbols), a URL, a
// path, or a version is a field echo / identifier / placeholder — not a literal
// credential. Real secrets carry entropy from digits/symbols or are long.
function isNonSecretKeywordValue(value) {
    const v = value.trim();
    return (
    // A short kebab/snake word-chain of letters (no digits/entropy): a field echo
    // or placeholder, not a credential — "token", "apiKey", "access-token",
    // "refresh_token", "my-secret-key". Real tokens carry digits/entropy; capped
    // at 3 segments / 25 chars so multi-word passphrases are still flagged.
    (v.length < 25 && /^[A-Za-z]+([-_][A-Za-z]+){0,2}$/.test(v)) ||
        /^https?:\/\//.test(v) || // a URL assigned to a *_key-ish field
        /^\/[\w-]/.test(v) || // absolute path
        /^\d+(\.\d+)*$/.test(v) // version / number
    );
}
// Identifier segments that mean the *value* is just echoing a credential field
// name (`token: access_token`, `api_key: api_key`), not a real secret.
const SECRET_WORD_SEGMENTS = new Set([
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "token",
    "key",
    "auth",
    "credential",
    "cred",
]);
// A field echo in an *unquoted* config value: the value is a pure letter
// identifier (no digits/entropy, ≤3 segments) whose own words name a credential
// — `access_token`, `refresh_token`, `api_key`, `clientSecret`, `TOKEN`. Unlike
// a bare non-keyword word (`vale`, which is a real — if weak — unquoted secret),
// echoing the field name carries no secret. Narrow on purpose so low-entropy
// real values aren't silently dropped.
function isKeywordEchoValue(value) {
    const v = value.trim();
    if (v.length >= 25 || !/^[A-Za-z]+([-_][A-Za-z]+){0,2}$/.test(v))
        return false;
    // Split on separators AND camelCase boundaries: access_token, accessToken,
    // clientSecret all become ["...","token"/"secret"/"key"].
    const words = v
        .replace(/([a-z])([A-Z])/g, "$1 $2")
        .toLowerCase()
        .split(/[-_ ]+/);
    if (words.some((w) => SECRET_WORD_SEGMENTS.has(w)))
        return true;
    // Glued all-lowercase compounds with no boundary to split on: apikey, …
    return /(apikey|accesstoken|refreshtoken|authtoken|secretkey|accesskey|privatekey)/.test(v.toLowerCase());
}
// RFC 2606 reserved *documentation* domains only — example.com/.org/.net/.edu and
// the .test / .invalid TLDs. Credentials pointing here are examples, not endpoints.
// Deliberately NOT localhost / loopback / .local / real services: CredData labels
// `user:pass@localhost` as a real secret, and a key on sentry.io is a real service.
const DOC_HOST = /(^|\.)(example\.(com|org|net|edu)|test|invalid)$/i;
/** The host portion of a URI/connection string that embeds credentials (the
 *  hostname run right after `@`). Restricted to hostname characters so a trailing
 *  quote/port/path doesn't contaminate it. Empty if there's no `user:pass@host`. */
function hostFromCreds(match) {
    const m = match.match(/@([A-Za-z0-9.-]+)/);
    return m ? m[1] : "";
}
// An all-UPPER screaming-snake identifier (≥1 underscore) assigned as a value is
// an env-var *name* being referenced, not a literal secret — `X = "GCM_AZREPOS_SP_SECRET"`.
// Real keys aren't pure [A-Z0-9_] identifiers (and AWS keys have no underscore).
function isEnvVarNameValue(value) {
    const v = value.trim();
    return v.length <= 60 && /^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$/.test(v);
}
// A near-monotonic character run (ABC…XYZ, 0123456789…, abcdef…). Scores high
// Shannon entropy (uniform distribution) but is an obvious filler, not a secret.
function isSequentialRun(value) {
    if (value.length < 8)
        return false;
    let adjacent = 0;
    for (let i = 1; i < value.length; i++) {
        const d = value.charCodeAt(i) - value.charCodeAt(i - 1);
        if (d === 1 || d === -1)
            adjacent++;
    }
    return adjacent / (value.length - 1) >= 0.8;
}
// Known non-secret "alphabet constants" that score high per-char entropy only because every
// character is distinct — biological/chemical code sets. The amino-acid alphabet was the
// canonical entropy FP: a 25-letter validation constant (incl. ambiguity codes BXZUO) in a
// bundled reference file scored 4.64 bits/char. Compared uppercased.
const KNOWN_ALPHABET_CONSTANTS = new Set([
    "ACDEFGHIKLMNPQRSTVWY", // 20 standard amino acids
    "ACDEFGHIKLMNPQRSTVWYBXZ", // + ambiguity codes B, X, Z
    "ACDEFGHIKLMNPQRSTVWYBXZUO", // + U (selenocysteine), O (pyrrolysine)
    "ACDEFGHIKLMNPQRSTVWYBJXZUO",
    "ACGT", "ACGU", "ACGTU", // DNA / RNA
    "ACGTURYSWKMBDHVN", // IUPAC nucleotide codes
]);
// An "alphabet constant" — a letters-only, single-case string whose characters are ALL DISTINCT
// and in alphabetical or a known biological order. High per-char entropy, zero secret bits. Shape,
// not threshold: bigger numbers can't separate these (a real AWS secret, a Google sheet id, and
// the amino-acid alphabet all clear 4.5). Guarded by all three conditions so a real letters-only
// key still fires — it has repeats, mixed case, or a non-sorted/unknown order (see must-fire test).
export function isAlphabetConstant(value) {
    const v = value.trim();
    if (!/^[A-Za-z]+$/.test(v) || v.length < 4)
        return false; // letters only — real secrets carry digits/+/=
    if (new Set(v).size !== v.length)
        return false; // (a) every character distinct
    if (v.toUpperCase() !== v && v.toLowerCase() !== v)
        return false; // (c) single case, no mixed-case randomness
    const sorted = [...v].sort().join("");
    return (v === sorted || // (b) alphabetical order (A–Z run / sorted subset), or
        [...v].reverse().join("") === sorted ||
        KNOWN_ALPHABET_CONSTANTS.has(v.toUpperCase()) // a known biological alphabet
    );
}
// A .NET assembly `PublicKeyToken` is a public identity token (like a Stripe
// publishable key), not a secret — e.g. publicKeyToken="b77a5c561934e089".
function isPublicKeyTokenField(keyName) {
    return /publickeytoken/i.test(keyName.replace(/[-_]/g, ""));
}
// The bare `key` keyword matches any field ending in "key" — including English
// words where "key" is glued to letters (monkey, donkey, turkey, whiskey, hockey,
// turnkey). A real key field has "key" as its own segment: a non-letter before it
// (app_key, api-key, MY_KEY, bare key) or a camelCase boundary (appKey). This flags
// the English words only; `app_key` etc. and the explicit keywords are unaffected.
function isEnglishKeyWord(keyName) {
    return /[a-z]key$/i.test(keyName) && !/[a-z]Key$/.test(keyName);
}
// A public key / token is published by design, not a secret (public_key, pubkey,
// publicKey, public-token).
function isPublicKeyField(keyName) {
    return /^pub(lic)?[_-]?(key|token)s?$/i.test(keyName);
}
// A dotted identifier / property path or code reference used as a value — an i18n
// key (`home.title`), config path (`app.module.name`), or a variable reference
// (`var.db_password`, `process.env.API_KEY`). Not a literal secret. Segments are
// letters + underscores only (no digits), so real keys / JWTs are unaffected.
function isDottedIdentifierValue(value) {
    const v = value.trim();
    return v.length < 60 && /^[A-Za-z][A-Za-z_]*(\.[A-Za-z][A-Za-z_]*)+$/.test(v);
}
function isMarkdown(path) {
    return /\.(md|markdown|mdx)$/i.test(path);
}
// A code identifier being *named* in docs (not a secret): a qualified path like
// `anthropic.AnthropicBetaServerSideFallback2026_07_01`, or a single CamelCase/snake token
// made of ≥2 real word-segments. Unlike isDottedIdentifierValue this allows digits and
// CamelCase. A random high-entropy secret (no dots, no word-segments) does NOT match, so it
// still fires. Used only for markdown surfaces (see the entropy layer).
function isCodeReferenceValue(value) {
    const v = value.trim();
    if (v.length > 80)
        return false;
    // Qualified path: ≥2 dot-joined identifier segments (digits/underscores allowed).
    if (/^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+$/.test(v))
        return true;
    // Single identifier token built from ≥2 alphabetic words (CamelCase / snake / digit splits).
    if (/^[A-Za-z_$][\w$]*$/.test(v)) {
        const words = v.split(/(?<=[a-z])(?=[A-Z])|[_0-9]+/).filter((w) => /^[A-Za-z]{3,}$/.test(w));
        return words.length >= 2;
    }
    return false;
}
// A VALUE that is itself a test/fixture marker — `password = "testpw"`,
// `hash = "fake_hash"`, `token = "mockToken"`. The test-fixture guard checks the
// field NAME; this checks the value. Scoped: a test word + a credential-ish word,
// digit, or end — so a real word like "testament" is NOT skipped.
function isTestValue(value) {
    return /^(test|fake|mock|dummy|sample|fixture|stub)[_-]?(pw|pass(word)?|hash|key|token|secret|value|data|cred(ential)?s?|[0-9]|$)/i.test(value.trim());
}
// A trivial example value common in AWS/API model files — a field-echo word with
// optional trailing digits (`"nextToken": "token123"`, `"id": "id1"`). Repeated-
// char examples ("1111…") are already caught by the randomness gate.
function isExampleValue(value) {
    return /^(token|key|secret|id|value|name|next|client|request|example|sample|string|foo|bar|baz)\d{0,4}$/i.test(value.trim());
}
// For non-password keyword fields only: a short all-letter value is a word or
// identifier, not a credential (`key: Corefile`, `ClientSecret = "Whatever;"`).
// Real keys/tokens carry digits/entropy; passwords are exempt (weak real passwords
// are short words). Trailing punctuation is stripped first. The 12-char floor keeps
// kebab/snake passphrases (`my-super-secret-key`) flagged.
function isShortWordValue(value) {
    const v = value.trim().replace(/[;,.:!?]+$/, "");
    return v.length >= 1 && v.length < 12 && /^[A-Za-z][A-Za-z_-]*$/.test(v);
}
// Values whose *shape* proves they're code/config structure, not a credential.
// Safe for ALL fields — passwords don't contain these forms:
//   - redaction markers:          "***Sensitive Data Redacted***"
//   - printf format strings:      "plugin.%s.src.subdir"
//   - UI labels ending in a colon:'Passwort:'
//   - domain/label keys w/ path:  "k8s.io/zone"
function isStructuralValue(value) {
    const v = value.trim();
    // A printf format string is template-shaped: alphanumerics, path/format chars,
    // and a format verb — NOT the dense symbols of a random password. So `%s` only
    // counts as a format string when the WHOLE value is template-shaped; a password
    // like "e!@$%s^&*j)_x+m." (which contains %s) keeps getting flagged.
    const isFormatString = /%[-+ #0]*\d*\.?\d*[sdifxXeEgGcvp]/.test(v) && /^[\w%.${}/:,*+\s()-]+$/.test(v);
    return (/\*{3,}/.test(v) ||
        isFormatString ||
        /^[A-Za-z][A-Za-z ]*:$/.test(v) ||
        /^[a-z0-9-]+(\.[a-z0-9-]+)+\/[\w.\-/]*$/i.test(v));
}
// Does the value carry enough randomness to be a credential? gitleaks' generic
// rule gates on this. A real key/token is high-entropy; a word, name, or slug
// (`server-2`, `Whatever`, `textArea2`) is not. Applied to NON-password fields
// only — real passwords are often low-entropy, which is vet's recall edge.
// Threshold ~3.0 keeps kebab passphrases (`my-super-secret-key` ≈ 3.4) and short
// mixed tokens (`Ab3Xy9Qm2` ≈ 3.2) while dropping words (`server-2` ≈ 2.5).
function looksRandom(value) {
    const v = value.trim();
    if (v.length < 6)
        return false; // too short to judge; other guards handle these
    const e = shannonEntropy(v);
    return e >= 3.0 || (v.length >= 20 && e >= 2.6);
}
// A UUID value (with dashes). On its own it's an identifier, but assigned near a
// token/secret keyword it's a credential (Go `tokenC := "…"`, a function argument).
const UUID_VALUE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i;
// Substring (not word-bounded) so it matches camelCase/suffixed names like
// `tokenC`, `authToken`, `setAuthToken`. Deliberately not bare `key`/`auth`.
const TOKEN_CONTEXT = /(token|secret|credential|api[_-]?key|apikey)/i;
// Code-structure punctuation (brackets/braces/angles, or a comma) — Go struct
// tags `key:"value9,range=[1:5]"`, arrays, generics. NON-password only: real
// passwords legitimately contain `,` `[` `]`, but API keys/tokens never do.
function hasCodePunctuation(value) {
    return /[,[\]{}<>]/.test(value);
}
// A field whose name marks it as a test fixture / mock / expected value
// (MOCK_ACCESS_TOKEN, expectedPassword, testApiKey) — not a live credential.
// Splits on separators AND camelCase so the marker is matched as a whole segment
// (so `latest_token`/`contest_key` are NOT caught).
const TEST_FIXTURE_WORDS = /^(mock|test|expected|sample|fake|dummy|stub|fixture|demo)$/;
function isTestFixtureField(keyName) {
    return keyName
        .replace(/([a-z])([A-Z])/g, "$1 $2")
        .toLowerCase()
        .split(/[-_ ]+/)
        .some((seg) => TEST_FIXTURE_WORDS.test(seg));
}
// A multi-word camelCase/PascalCase identifier with no digits — a code constant
// or enum name (`keyEquivalentModifierMask`), not a secret. Requires ≥2 case
// transitions so an all-lowercase passphrase (`correcthorsebattery`) or a single
// capitalized word (`MyPassword`) is still flagged. Real keys carry digits/entropy.
function isCodeIdentifierValue(value) {
    const v = value.trim();
    return /^[A-Za-z]+$/.test(v) && (v.match(/[a-z][A-Z]/g) ?? []).length >= 2;
}
// HTTP Authorization header credentials — `Authorization: Basic|Bearer|NTLM <cred>`.
// A large class of real secrets (CredData) that the keyword/provider layers miss.
// Variable tokens (${T}, <token>, $VAR) are excluded by the credential charset,
// which admits only base64url characters. Group 1 = scheme, group 2 = credential.
const AUTH_HEADER = /\b(?:proxy-)?authorization\s*[:=]\s*["'`]?\s*(basic|bearer|ntlm|negotiate)\s+([A-Za-z0-9+/=._~-]{8,})/i;
// Standalone `Basic <base64>` without the `Authorization:` prefix — e.g. a JSON
// value `"value": "Basic ZHR4…=="`. Safe because the base64 must decode to real
// `user:pass` (prose like "Basic authentication" is rejected by that check).
const BASIC_STANDALONE = /\bBasic\s+([A-Za-z0-9+/]{16,}={0,2})/;
// Standalone `Bearer <token>` without the `Authorization:` prefix (`"value":
// "Bearer ru4o…"`). Requires a ≥20-char token AND a credential shape (a digit, or
// base64/JWT punctuation) so prose like "Bearer bonds are financial" is rejected.
const BEARER_STANDALONE = /\bBearer\s+([A-Za-z0-9._-]{20,})/;
// Common placeholder passwords in URL credentials — doc/example values, not real
// secrets (minio:changeme@…, user:password@…).
const PLACEHOLDER_PASSWORD = /^(changeme|change_me|password|passwd|pass|pwd|secret|user(name)?|admin|root|example|examplepass|test|xxx+|your[_-]?password|placeholder)$/i;
// Decode a base64 Basic credential; returns the `user:pass` string, or null if it
// isn't valid base64 / doesn't decode to text. Used to confirm a real Basic header
// (decodes to `user:pass`) and reject random base64 that merely looks like one.
function decodeBasic(b64) {
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64))
        return null;
    try {
        const s = typeof atob === "function"
            ? atob(b64)
            : // eslint-disable-next-line no-undef
                Buffer.from(b64, "base64").toString("latin1");
        return /^[\x20-\x7e]*$/.test(s) ? s : null; // printable ASCII only
    }
    catch {
        return null;
    }
}
// ─── Layer 3: Shannon Entropy ────────────────────────────────────
export function shannonEntropy(str) {
    if (str.length === 0)
        return 0;
    const freq = new Map();
    for (const ch of str) {
        freq.set(ch, (freq.get(ch) ?? 0) + 1);
    }
    let entropy = 0;
    const len = str.length;
    for (const count of freq.values()) {
        const p = count / len;
        entropy -= p * Math.log2(p);
    }
    return entropy;
}
const QUOTED_STRING_PATTERN = /["'`]([^"'`\n]{8,200})["'`]/g;
function isNonSecretValue(value) {
    return (/^https?:\/\//.test(value) || // URLs
        /^file:\/\//.test(value) || // file URIs
        /^\/[\w-]/.test(value) || // absolute paths
        // Windows paths: drive-letter (C:\…), UNC (\\server\…), or any value with a
        // backslash separator (.pdb/.dll build paths). Secrets are drawn from
        // [A-Za-z0-9_\-+/=.:~] and never contain a backslash — common entropy noise.
        /^[a-z]:[\\/]/i.test(value) ||
        /\\/.test(value) ||
        // Relative / home-anchored paths: ./x, ../a/b, ~/dir. A filesystem path is
        // word segments, not a contiguous token — but a long one (../Mend_And_Fortify/
        // Fortify/fortify-emrg-viewgen-scr-Svcs) can score high entropy and be mistaken
        // for a secret.
        /^(\.{1,2}|~)[\\/]/.test(value) ||
        // Bare multi-segment path (a/b/c): 3+ segments that are all plain file/dir
        // names (word chars, dot, dash, tilde — no base64 +/= noise). A single-slash
        // value is left to the entropy check (could be a base64 token with one "/").
        (value.split(/[\\/]/).length >= 3 && value.split(/[\\/]/).every((s) => /^[\w.~-]*$/.test(s))) ||
        // A relative file path ending in a filename with an extension (schema/dml-chart.xsd,
        // ISO-IEC29500-4_2016/dml-chart.xml) — asset/schema references common in docx/pptx/
        // xlsx skills, not secrets. Needs a slash + a short alpha extension; base64 tokens
        // (which carry +/=) never match, so real secrets are still entropy-checked.
        (/[\\/]/.test(value) && /^[\w.~/\\-]+\.[A-Za-z]{2,6}$/.test(value)) ||
        // Variable-rooted path: $PROJECT_DIR$/…, $HOME/…, ${VAR}/…, %APPDATA%\… — an
        // IDE/shell path macro (JetBrains .idea, Eclipse), never a literal secret.
        // (Does not match bcrypt/argon2 "$2b$…" — no path separator follows the macro.)
        /^(\$\{?\w+\}?\$?|%\w+%)[\\/]/.test(value) ||
        /^arn:/.test(value) || // AWS ARNs
        /^[\w.-]+\.\w{2,}\//.test(value) || // registry.io/image, domain/path
        /:\w[\w.-]*$/.test(value) || // image:tag patterns (cr.io/img:v1.2)
        /^\d+\.\d+\.\d+/.test(value) || // version numbers (1.2.3, 10.0.0.1)
        // Subresource-integrity / checksum digests (base64), e.g. "sha256-…", "sha512-…".
        // High-entropy but not secrets — common in lockfiles and <script integrity>.
        /^sha(1|224|256|384|512)-[A-Za-z0-9+/=]+$/i.test(value) ||
        // Data URIs, e.g. "data:image/png;base64,…" — encoded assets, not credentials.
        /^data:[\w.+-]+\/[\w.+-]+/i.test(value) ||
        // Contains whitespace → prose/markup, not a contiguous secret token. Catches
        // structured strings like RDF "@prefix rdf: <http://…> ." that score high on
        // entropy. Keyword-based secrets with spaces are still caught by Layer 2.
        /\s/.test(value) ||
        // Contains CSS/markup/code structural punctuation — SVG path data ("M10,20L…"),
        // inline styles ("fill:#fff;stroke:…"), minified JS/CSS, or an AWS model /
        // Smithy shape id ("com.amazonaws.kendra#ListDataSources", "shape#NotFound").
        // Real credential tokens never contain ; { } < > ( ) , or #.
        /[;{}<>(),#]/.test(value) ||
        // Non-printable-ASCII → translated text (Django .po files, docs/ja), not a
        // secret. (The keyword layer had this; the entropy layer did not.)
        /[^ -~]/.test(value) ||
        // Reverse-DNS identifier or dotted hostname — AWS/Smithy namespaces
        // ("com.amazonaws.kendra") and internal hostnames with hash segments
        // ("x.dc2.internal.e5b0abc.consul"). 3+ dotted word segments; secrets don't
        // have dots (JWTs are caught by Layer 1).
        /^[\w-]+(\.[\w-]+){2,}\.?$/.test(value) ||
        // Contains a URL/URI scheme anywhere (namespaces, endpoints). Any *credentialed*
        // URL is still flagged separately by the connection-string layer.
        /\w+:\/\//.test(value));
}
// ─── Helpers ─────────────────────────────────────────────────────
function redact(value) {
    if (value.length <= 8)
        return "****";
    return value.slice(0, 4) + "****" + value.slice(-4);
}
function fileName(path) {
    return path.split("/").pop() ?? path;
}
// ─── Credential lifetime classification ──────────────────────────
// Provider-prefix rule IDs whose credential type is static / non-expiring.
const LONG_LIVED_RULE_IDS = new Set([
    "aws-access-key", // AKIA (static IAM); ASIA session tokens handled separately
    "github-token",
    "gitlab-token",
    "npm-token",
    "google-api-key",
    "stripe-key",
    "slack-token",
    "openai-key",
    "private-key-block",
    "connection-string-uri",
    "connection-string-jdbc",
    "connection-string-dotnet",
    "url-embedded-credentials",
]);
const JWT_PATTERN = /^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
/** A JWT that carries an `exp` claim is a short-lived token by design. */
function jwtHasExpiry(value) {
    if (!JWT_PATTERN.test(value))
        return false;
    try {
        const b64 = value.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
        const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
        const json = JSON.parse(atob(padded));
        return typeof json.exp === "number";
    }
    catch {
        return false;
    }
}
/**
 * Classify how long-lived a detected credential is. Long-lived/static
 * credentials in agent reach are the higher-risk artefact.
 */
function classifyLifetime(ruleId, value) {
    // Ephemeral by construction.
    if (ruleId === "aws-access-key" && /ASIA[0-9A-Z]{16}/.test(value))
        return "short-lived";
    if (jwtHasExpiry(value))
        return "short-lived";
    if (LONG_LIVED_RULE_IDS.has(ruleId))
        return "long-lived";
    // keyword-secret / high-entropy with no type signal.
    return "unknown";
}
function suggestionFor(lifetime) {
    return lifetime === "long-lived" ? PREFER_SHORT_LIVED : MOVE_TO_ENV;
}
// ─── Main Scanner ────────────────────────────────────────────────
/**
 * Scans the active file's content for hardcoded secrets using 4 detection layers:
 *   Layer 1: Known provider prefixes (AWS, GitHub, Stripe, etc.) — severity: error
 *   Layer 2: Keyword + literal value (password, secret, token, etc.) — severity: warning
 *   Layer 3: Shannon entropy on quoted strings — severity: warning
 *   Layer 4: Connection strings (mongodb://, postgres://, etc.) — severity: warning
 *   Layer 5: Context filtering applied inline (skip comments, test files, placeholders)
 */
export function scanSecrets(context, _partial) {
    const secretFindings = [];
    const wastePatterns = [];
    const file = context.activeFile;
    if (!file?.content)
        return { secretFindings };
    if (shouldSkipFile(file.path, file.content.length))
        return { secretFindings };
    const lines = file.content.split("\n");
    const flaggedLines = new Set();
    const configFile = isConfigFilePath(file.path, file.languageId);
    const commentPattern = commentPatternFor(file.path, file.languageId);
    for (let i = 0; i < lines.length && secretFindings.length < MAX_FINDINGS_PER_FILE; i++) {
        const line = lines[i];
        if (shouldSkipLine(line, commentPattern))
            continue;
        // Layer 1: Provider prefixes. Scan EVERY match on the line (not just the first) and apply the
        // allowlist PER MATCH — otherwise a documented example placed first (AKIAIOSFODNN7EXAMPLE) is
        // dropped and hides a real key after it on the same line ("Example AKIA…, real AKIA…").
        for (const { id, label, pattern } of PROVIDER_PREFIXES) {
            const g = pattern.global ? pattern : new RegExp(pattern.source, pattern.flags + "g");
            g.lastIndex = 0;
            let m;
            let real = null;
            while ((m = g.exec(line)) !== null) {
                if (!isPlaceholderToken(m[0]) && !isDocumentedExample(m[0])) {
                    real = m[0];
                    break;
                }
                if (m.index === g.lastIndex)
                    g.lastIndex++; // guard against a zero-width match looping
            }
            if (real) {
                const lifetime = classifyLifetime(id, real);
                secretFindings.push({
                    id: `${id}-${file.path}-${i + 1}`,
                    filePath: file.path,
                    lineNumber: i + 1,
                    ruleId: id,
                    layer: 1,
                    severity: "error",
                    label,
                    description: `${label} found in ${fileName(file.path)} line ${i + 1}`,
                    matchPreview: redact(real),
                    suggestion: suggestionFor(lifetime),
                    lifetime,
                });
                flaggedLines.add(i);
                break; // One finding per line for Layer 1
            }
        }
        // Layer 1b: Authorization header credentials (Basic/Bearer/NTLM). Runs after
        // Layer 1 so a `Bearer eyJ…` JWT is attributed to the jwt rule, not double-flagged.
        if (!flaggedLines.has(i)) {
            // Authorization header → [full, scheme, credential]. Fall back to a
            // standalone `Basic <base64>` (no Authorization: prefix — e.g. a JSON value).
            const am = AUTH_HEADER.exec(line);
            let scheme = "";
            let cred = "";
            if (am) {
                scheme = am[1].toLowerCase();
                cred = am[2];
            }
            else {
                const sm = BASIC_STANDALONE.exec(line);
                if (sm) {
                    scheme = "basic";
                    cred = sm[1];
                }
                else {
                    const bs = BEARER_STANDALONE.exec(line);
                    // Credential-shaped only (a digit or base64/JWT punctuation) so prose
                    // like "Bearer bonds are financial instruments" is rejected.
                    if (bs && /[0-9._-]/.test(bs[1])) {
                        scheme = "bearer";
                        cred = bs[1];
                    }
                }
            }
            if (cred) {
                let detected = !isPlaceholder(cred) && !isEnvVarNameValue(cred) && !isInterpolation(cred);
                let label = "Authorization credential";
                if (detected && scheme === "basic") {
                    const decoded = decodeBasic(cred);
                    detected = decoded !== null && decoded.includes(":"); // real Basic → user:pass
                    label = "Basic Authorization credential";
                }
                else if (detected && scheme === "bearer") {
                    detected = cred.length >= 16; // opaque bearer token (JWTs already handled)
                    label = "Bearer token in Authorization header";
                }
                else if (detected) {
                    detected = cred.length >= 16;
                    label = `${scheme.toUpperCase()} Authorization credential`;
                }
                if (detected) {
                    const lifetime = classifyLifetime(`auth-header-${scheme}`, cred);
                    secretFindings.push({
                        id: `auth-header-${scheme}-${file.path}-${i + 1}`,
                        filePath: file.path,
                        lineNumber: i + 1,
                        ruleId: `auth-header-${scheme}`,
                        layer: 1,
                        severity: "warning",
                        label,
                        description: `${label} in ${fileName(file.path)} line ${i + 1}`,
                        matchPreview: redact(cred),
                        suggestion: suggestionFor(lifetime),
                        lifetime,
                    });
                    flaggedLines.add(i);
                }
            }
        }
        // Layer 2: Keyword + assignment (quoted or unquoted for config files)
        if (!flaggedLines.has(i)) {
            const quotedMatch = KEYWORD_PATTERN.exec(line);
            const kwMatch = quotedMatch ?? (configFile ? KEYWORD_UNQUOTED_PATTERN.exec(line) : null);
            if (kwMatch) {
                const keyName = kwMatch[1];
                let value = kwMatch[2];
                // The keyword is a URL *query parameter* (…://host?token=…&client_id=…),
                // not a config assignment. The unquoted pattern greedily grabs the rest of
                // the query string ("access_token&client_id=abc") as the value; bound it to
                // the actual parameter (terminate at & / # / whitespace) and strip a stray
                // closing quote so the real value is what gets judged below. A real secret
                // in a query string (?api_key=<entropy>) still fails the echo/placeholder
                // guards and is flagged; a known provider key is already caught by Layer 1.
                const inUrl = quotedMatch === null && /:\/\//.test(line.slice(0, kwMatch.index));
                if (inUrl)
                    value = value.split(/[&#\s]/)[0].replace(/^["'`]+|["'`]+$/g, "");
                // FRONT GATE: the key must NAME a secret as a whole word (not a glued substring like
                // monkey / tokenizer / standard_inchi_key). A bare `key` is weak — its value must look
                // like a real token. This replaces the old name-based exception filters.
                const kind = keyNameKind(keyName);
                if (!kind)
                    continue;
                if (kind === "key" && !isTokenShapedValue(value))
                    continue;
                // A password field (password/passwd/pwd as a whole token) grants short/low-entropy
                // values the password exemption. `pass` alone is NOT a password field (it's the FP
                // source — `PASS: "PASS"`), so it's already rejected by the front gate above.
                const nameTokens = tokenizeKeyName(keyName);
                const isPwdField = nameTokens.includes("password") ||
                    nameTokens.includes("passwd") ||
                    nameTokens.includes("pwd");
                // The field-echo guard skips bare-word / URL / path / version values — BUT
                // for password fields a bare word IS a real (weak) password (`"password":
                // "brcsn"`), so there we skip only URL/path/version, not bare words. Obvious
                // junk (root/test/changeme) is still dropped by the placeholder guard.
                const isFieldEcho = isPwdField
                    ? isUrlPathVersionValue(value)
                    : (quotedMatch !== null && isNonSecretKeywordValue(value)) ||
                        (quotedMatch === null && isKeywordEchoValue(value));
                // The keyword also appears in prose (`echo "... add as secret:"`) where the
                // unquoted "value" is just a stray quote/punctuation — not credential-shaped.
                const stripped = value.replace(/^["'`]+|["'`]+$/g, "").trim();
                const isProse = quotedMatch === null && (stripped.length < 3 || !/[A-Za-z0-9]/.test(stripped));
                const isVariable = isInterpolation(value);
                // The keyword is a segment of an AWS ARN (…:secretsmanager:…:secret:plt/…),
                // i.e. a resource identifier, not an assignment — not a secret.
                const inArn = /\barn:[a-z0-9-]*:/i.test(line.slice(0, kwMatch.index));
                // The unquoted value is a code expression, not a literal — e.g. a C/C++
                // parser assignment `cur_token = yyextra->lookahead_token;`, `SECRET = 641,`,
                // `token = tokens[i];`. Code punctuation (-> :: ; () [] {} <> or a trailing
                // comma) never appears in a credential. (Unquoted path only; base64 secrets
                // using / + = are unaffected.)
                const isCodeExpr = quotedMatch === null && /->|::|[;(){}[\]<>]|,\s*$/.test(value);
                // .NET PublicKeyToken is a public identity token; a screaming-snake value is
                // an env-var *name* reference, not a literal secret (CredData false alarms).
                const isPublicToken = isPublicKeyTokenField(keyName);
                const isEnvRef = isEnvVarNameValue(value);
                // The bare `key` keyword also matches English `-key` words (monkey, hockey)
                // and public-key fields — neither is a secret.
                const isNonKeyField = isEnglishKeyWord(keyName) || isPublicKeyField(keyName);
                // A dotted property path / i18n key as the value (`key = "home.title"`).
                const isDottedId = isDottedIdentifierValue(value);
                // A value containing whitespace is prose/a sentence, not a contiguous
                // credential token ("Failed to retrieve the generated key.", "Test Secret").
                const hasWhitespace = /\s/.test(value);
                // The field is a test fixture / mock (MOCK_ACCESS_TOKEN, expectedPassword).
                const isTestFixture = isTestFixtureField(keyName);
                // The value is a multi-word code identifier (keyEquivalentModifierMask).
                const isCodeIdent = isCodeIdentifierValue(value);
                // Length floor: non-password fields require ≥8 chars (gitleaks' generic
                // floor); password fields only ≥4 (real passwords are short — this recovers
                // ~1,584 CredData passwords the old 8-char rule hid). Junk is handled by the
                // placeholder guard.
                const tooShort = value.trim().length < (isPwdField ? 4 : 8);
                const isPrimitiveType = /^(u?int(8|16|32|64)?|float(32|64)?|string|bool(ean)?|byte|rune|char|double|long|short|object|void|any|date(time)?|guid|uuid)$/i.test(value.trim());
                // Randomness slice: on non-password fields, a short all-letter value is a
                // word/identifier, not a credential (`ClientSecret = "Whatever;"`, `key:
                // Corefile`). Real keys carry digits/entropy; passwords are exempt.
                const isWordValue = !isPwdField && isShortWordValue(value);
                // A value containing non-printable-ASCII characters is translated UI text,
                // not a secret (`"lockPassword": "パスワード"`, "пароль", "账户密码"). Real
                // secrets are drawn from printable ASCII.
                const isNonAscii = /[^ -~]/.test(value);
                // Code/config structure (format strings, label keys, k8s keys) and
                // sequential hex test vectors (0123…, FEDC…) — not credentials. The
                // bracket/comma check is non-password-only (passwords contain `,[]`).
                const isStructural = isStructuralValue(value) ||
                    isSequentialRun(value) ||
                    (!isPwdField && hasCodePunctuation(value));
                // Randomness gate (gitleaks-style): a non-password value that isn't random
                // enough is a word/name/slug, not a credential (`server-2`, `Whatever`).
                // Passwords are exempt — real passwords are often low-entropy (vet's edge).
                const isNotRandom = !isPwdField && !looksRandom(value);
                // Test-fixture value (testpw/fake_hash) or a trivial API example value
                // (token123) — not a real credential. (From the noise benchmark.)
                const isExampleOrTest = isTestValue(value) || (!isPwdField && isExampleValue(value));
                if (!isPlaceholder(value) &&
                    !isPlaceholderToken(value) && // provider-shaped doc sample: ghp_your_github_token, xoxp-new-...
                    !isFieldEcho &&
                    !isProse &&
                    !isVariable &&
                    !inArn &&
                    !isCodeExpr &&
                    !isPublicToken &&
                    !isEnvRef &&
                    !isNonKeyField &&
                    !isDottedId &&
                    !hasWhitespace &&
                    !isTestFixture &&
                    !isCodeIdent &&
                    !tooShort &&
                    !isPrimitiveType &&
                    !isWordValue &&
                    !isNonAscii &&
                    !isStructural &&
                    !isNotRandom &&
                    !isSelfReferentialFieldValue(keyName, value) && // forgot-password, hashed_password: a label, not a credential
                    !isExampleOrTest) {
                    const lifetime = classifyLifetime("keyword-secret", value);
                    secretFindings.push({
                        id: `keyword-${keyName}-${file.path}-${i + 1}`,
                        filePath: file.path,
                        lineNumber: i + 1,
                        ruleId: "keyword-secret",
                        layer: 2,
                        severity: "warning",
                        label: "Hardcoded secret",
                        description: `Hardcoded ${keyName} in ${fileName(file.path)} line ${i + 1}`,
                        matchPreview: `${keyName} = "${redact(value)}"`,
                        suggestion: suggestionFor(lifetime),
                        lifetime,
                    });
                    flaggedLines.add(i);
                }
            }
        }
        // Layer 2b: a UUID value near a token/secret keyword — e.g. Go `tokenC :=
        // "7154…"`, or a UUID passed as a function argument. The keyword-assignment
        // pattern misses these (name doesn't end in the keyword, or no `=`); the
        // token/secret context on the line makes the UUID a credential, not an id.
        if (!flaggedLines.has(i)) {
            const um = UUID_VALUE.exec(line);
            if (um && TOKEN_CONTEXT.test(line)) {
                const lifetime = classifyLifetime("keyword-secret", um[0]);
                secretFindings.push({
                    id: `keyword-uuid-${file.path}-${i + 1}`,
                    filePath: file.path,
                    lineNumber: i + 1,
                    ruleId: "keyword-secret",
                    layer: 2,
                    severity: "warning",
                    label: "Hardcoded secret",
                    description: `Hardcoded token (UUID) in ${fileName(file.path)} line ${i + 1}`,
                    matchPreview: redact(um[0]),
                    suggestion: suggestionFor(lifetime),
                    lifetime,
                });
                flaggedLines.add(i);
            }
        }
        // Layer 4: Connection strings
        if (!flaggedLines.has(i)) {
            for (const { id, label, pattern, requiresCreds } of CONNECTION_STRING_PATTERNS) {
                const csMatch = pattern.exec(line);
                if (csMatch) {
                    // A connection URI without embedded credentials is just a host
                    // reference (e.g. Spring's spring.datasource.url), not a secret.
                    if (requiresCreds && !CONN_CREDS.test(csMatch[0])) {
                        continue;
                    }
                    // Creds whose password is a variable (${GH_TOKEN}, {{var}}, …) or a placeholder
                    // (minio:changeme@, user:pass@, user:password@) are a doc example, not a literal secret.
                    // Applies to every connection-string form (fix #7), not just url-embedded-credentials.
                    const connPw = connStringPassword(id, csMatch);
                    if (connPw && (isInterpolation(connPw) || PLACEHOLDER_PASSWORD.test(connPw))) {
                        continue;
                    }
                    // Credentials pointing at a reserved / documentation host (example.com,
                    // localhost, …) are examples, not real endpoints — skip (CredData FPs).
                    const credHost = hostFromCreds(csMatch[0]);
                    if (credHost && DOC_HOST.test(credHost)) {
                        continue;
                    }
                    const lifetime = classifyLifetime(id, csMatch[0]);
                    secretFindings.push({
                        id: `${id}-${file.path}-${i + 1}`,
                        filePath: file.path,
                        lineNumber: i + 1,
                        ruleId: id,
                        layer: 4,
                        severity: "warning",
                        label,
                        description: `${label} in ${fileName(file.path)} line ${i + 1}`,
                        matchPreview: redact(csMatch[0]),
                        suggestion: suggestionFor(lifetime),
                        lifetime,
                    });
                    flaggedLines.add(i);
                    break;
                }
            }
        }
    }
    // Layer 3: Entropy scan on quoted strings (skip lines already flagged).
    // Skipped wholesale for generated/asset files, which are entropy noise.
    for (let i = 0; i < lines.length &&
        secretFindings.length < MAX_FINDINGS_PER_FILE &&
        !skipEntropyForFile(file.path); i++) {
        if (flaggedLines.has(i))
            continue;
        if (shouldSkipLine(lines[i], commentPattern))
            continue;
        QUOTED_STRING_PATTERN.lastIndex = 0;
        let qMatch;
        while ((qMatch = QUOTED_STRING_PATTERN.exec(lines[i])) !== null &&
            secretFindings.length < MAX_FINDINGS_PER_FILE) {
            const value = qMatch[1];
            if (isNonSecretValue(value))
                continue;
            if (isPlaceholder(value))
                continue;
            if (isSequentialRun(value))
                continue; // ABC…XYZ / 012345… — high entropy, not a secret
            if (isAlphabetConstant(value))
                continue; // amino-acid / nucleotide code set — distinct letters, not a secret
            // In markdown, a backtick code span is documentation: a qualified/CamelCase code
            // identifier (even with digits, e.g. `anthropic.AnthropicBetaServerSideFallback2026_07_01`)
            // is a symbol being named, not a secret. Scoped to .md so real .env/config secrets
            // are unaffected.
            if (isMarkdown(file.path) && isCodeReferenceValue(value))
                continue;
            if (value.length < MIN_ENTROPY_LENGTH)
                continue;
            const entropy = shannonEntropy(value);
            if (entropy > ENTROPY_THRESHOLD) {
                const lifetime = classifyLifetime("high-entropy", value);
                secretFindings.push({
                    id: `high-entropy-${file.path}-${i + 1}`,
                    filePath: file.path,
                    lineNumber: i + 1,
                    ruleId: "high-entropy",
                    layer: 3,
                    severity: "warning",
                    label: "High-entropy string",
                    description: `Potential secret (entropy ${entropy.toFixed(1)}) in ${fileName(file.path)} line ${i + 1}`,
                    matchPreview: redact(value),
                    suggestion: suggestionFor(lifetime),
                    lifetime,
                });
                flaggedLines.add(i);
                break; // One entropy finding per line
            }
        }
    }
    // Generate waste pattern if any secrets found
    if (secretFindings.length > 0) {
        wastePatterns.push({
            ruleId: "secret-in-content",
            source: file.path,
            description: `${secretFindings.length} potential secret(s) found in ${fileName(file.path)}`,
            severity: "warning",
            suggestion: "Move secrets to environment variables or a secrets manager before prompting",
        });
    }
    // Stamp detection confidence (orthogonal to severity): the keyword + entropy layers are
    // heuristics with a known false-positive tail → "low" (shown, but the gate won't block on
    // them); pattern-matched provider tokens and private keys are precise → "high".
    for (const f of secretFindings) {
        f.confidence = f.ruleId === "keyword-secret" || f.ruleId === "high-entropy" ? "low" : "high";
    }
    return { secretFindings, wastePatterns };
}
//# sourceMappingURL=secret-scanner.js.map
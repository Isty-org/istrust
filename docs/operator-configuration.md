# Configure an Istrust installation

Choose a permanent HTTPS origin for the issuer before registering clients or
Passkeys. Enter it as `PUBLIC_BASE_URL`, for example `https://login.example.org`.
Discovery, token issuance and SAML use this origin. If you also set `OIDC_ISSUER`,
the two values must match. Put the service behind HTTPS and enable `COOKIE_SECURE`.
Leave `COOKIE_DOMAIN` empty for host-only session cookies.

| Setting | What to enter |
|---|---|
| `AUTH_TRUSTED_HOSTS` | The issuer hostname is trusted by default. List any additional ingress hostnames explicitly, separated by commas, including the issuer. Use ASCII DNS names or IP addresses without ports or wildcards. |
| `CORS_ORIGINS` | Comma-separated browser origins, including the scheme and any non-default port. In production the default is empty. A redirect URI does not grant cross-origin API access. |
| Client redirect URIs | Register each complete callback URI on its OAuth client. Scheme, host, port, path and query must match the authorization request. |
| `WEBAUTHN_RP_ID` | The default is the issuer hostname. Set a different eligible parent domain only during initial configuration when that is the intended Passkey scope. |
| `WEBAUTHN_ORIGINS` | The default is the exact issuer origin. Add each permitted origin explicitly. A common domain suffix does not grant a page access. |
| `APP_NAME` | Name shown to people signing in. The default is Istrust. Each OAuth application keeps its own display name and branding. |
| `DEFAULT_LOCALE` | Choose `ru` (default) or `en`. An explicit language choice persists in the browser cookie. Without a saved choice, a supported `Accept-Language` preference takes priority over this setting. A sign-in email uses the language of the form that requested it. |
| `INTERFACE_LOGO_PATH` | Optional local image under `/static/`. Supply the corresponding file in the installed static directory. |
| `SUPPORT_EMAIL` | Optional public address controlled by the operator. |
| `REGISTRATION_DOCUMENTS_FILE` | Operator-approved documents for new accounts. Follow [the document format and consent flow](registration-documents.md). |

The default Istrust sign-in page includes a local Isty logo. The creator's
site opens only when someone follows the link. Set `APP_NAME` to your service
name or configure `INTERFACE_LOGO_PATH` to switch to your own identity
and remove this link. Restart the service to apply the new settings.

Install logos from a trusted source in the public static directory. Use PNG,
WebP or JPEG with the matching file signature. SVG logos can contain UTF-8
geometry up to 256 KiB. Paths, groups, basic shapes, solid colors, strokes and
geometric transforms are supported. Export artwork with gradients, embedded
images, stylesheets, document type declarations or linked resources as a raster image. An
optional UTF-8 XML declaration is accepted.

Keep this directory writable only by the deployment process. The static server
publishes the installed files directly, including files that have never been
selected as logos. Review new artwork and replacements before installation.
Check image dimensions and rendering cost on a mobile device. A raster format
signature identifies the file type and places no limit on decoded image size.

Keep the RP ID stable for enrolled people. Changing the issuer also changes how
clients identify subjects. Plan each change explicitly before moving authentication to
another domain. Test discovery, an existing Passkey, a new authorization with PKCE
and session revocation against your staging issuer.

For a parent RP ID, Istrust checks a local snapshot of the
[Public Suffix List](https://publicsuffix.org/list/), including private hosting
providers. A suffix shared by unrelated tenants cannot serve as the parent RP ID.
Update the pinned `publicsuffixlist` dependency alongside browser compatibility
tests. The running service does not download the list.

[OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig)
defines issuer verification. [RFC 9700, section 2.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1)
covers callback matching and PKCE. The [WebAuthn specification](https://www.w3.org/TR/webauthn-3/#relying-party-identifier)
describes an RP ID and the browser's domain checks.

For a development installation, use an HTTP loopback origin such as
`http://localhost:8080`. Do not use loopback issuer, browser origins or cookie
settings for a production deployment. A local health probe on the service host
can use loopback for `/health` and `/ready`.

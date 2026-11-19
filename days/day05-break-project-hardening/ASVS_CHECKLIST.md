# OWASP ASVS 5.0 Checklist: IronPeak Fitness

Chapters V6, V7, V8, V13, V14 and V16, every requirement, levels L1–L3.
Requirement text is taken from the official ASVS 5.0 source (github.com/OWASP/ASVS, `5.0/en`), shortened to fit.
Status reflects branch `break-hardening` (tag `break-after`). Proof IDs (F01–F28) refer to [`scripts/security_proofs.py`](../../scripts/security_proofs.py)
and [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md); policy references are to [SECURITY.md](../../SECURITY.md).

**Target: ASVS Level 2.** Every L1 requirement in these chapters is ✅ Pass or ➖ N/A.
Open L2 items: 6.2.12 (live breached-password check), 6.3.3 (MFA for members), 6.4.4 (lost-authenticator recovery),
6.6.1 (SMS for reset only, phone not verified), 7.4.5 (admin session termination UI), 13.3.1 (secrets vault),
14.2.4 (encryption at rest), 16.4.3 (central log server), 16.5.2 (circuit breaker for SMS gateway).

## Summary

| Chapter | Requirements | ✅ Pass | ⚠️ Partial | ❌ Not met | ➖ N/A |
|---|---|---|---|---|---|
| V6 Authentication | 47 | 28 | 4 | 3 | 12 |
| V7 Session Management | 19 | 14 | 1 | 1 | 3 |
| V8 Authorization | 13 | 7 | 0 | 1 | 5 |
| V13 Configuration | 21 | 13 | 3 | 2 | 3 |
| V14 Data Protection | 13 | 10 | 1 | 1 | 1 |
| V16 Security Logging and Error Handling | 17 | 15 | 1 | 1 | 0 |
| **Total** | **130** | **87** | **10** | **9** | **24** |

## V6 Authentication

| ID | L | Requirement (ASVS 5.0 text, shortened) | Status | Evidence |
|---|---|---|---|---|
| 6.1.1 | 1 | Application documentation defines how controls such as rate limiting, anti-automation, and adaptive response, are used to defend against attacks… | ✅ Pass | SECURITY.md §1.2 documents throttling/lockout limits; enforced in `authenticate()`, `login_blocked()` (app.py:73-74, 436-444) |
| 6.1.2 | 2 | A list of context-specific words is documented in order to prevent their use in passwords. The list could include permutations of organization… | ✅ Pass | SECURITY.md §1.3 lists context words; `PASSWORD_BANNED_WORDS` in app.py |
| 6.1.3 | 2 | Verify that, if the application includes multiple authentication pathways, these are all documented together with the security controls and… | ✅ Pass | SECURITY.md §1.1 documents all 5 pathways and their controls |
| 6.2.1 | 1 | User set passwords are at least 8 characters in length although a minimum of 15 characters is strongly recommended. | ✅ Pass | Minimum 12 characters (`PASSWORD_MIN_LENGTH`, app.py:77). Proof F12 |
| 6.2.2 | 1 | Users can change their password. | ✅ Pass | `/account` → `POST /account/password` (app.py `change_password`). Proof F23 |
| 6.2.3 | 1 | Password change functionality requires the user's current and new password. | ✅ Pass | Current password re-verified by `_check_current_password()`; failures count towards lockout. Proof F23 |
| 6.2.4 | 1 | Passwords submitted during account registration or password change are checked against an available set of, at least, the top 3000 passwords which… | ✅ Pass | `common-passwords.txt`: 5,048 entries (top 5,000 passwords of length ≥ 12 from SecLists xato top-1M + context words), checked at register, change and reset. Proof F12 |
| 6.2.5 | 1 | Passwords of any composition can be used, without rules limiting the type of characters permitted. There must be no requirement for a minimum… | ✅ Pass | `password_policy_error()` checks only length, blocklist and username, with no character-class rules |
| 6.2.6 | 1 | Password input fields use type=password to mask the entry. Applications may allow the user to temporarily view the entire masked password, or the… | ✅ Pass | `type="password"` on every password field (login, register, forgot, account) |
| 6.2.7 | 1 | "paste" functionality, browser password helpers, and external password managers are permitted. | ✅ Pass | No paste blocking; `autocomplete=current-password/new-password` lets password managers work |
| 6.2.8 | 1 | The application verifies the user's password exactly as received from the user, without any modifications such as truncation or case transformation. | ✅ Pass | Password passed to Argon2 exactly as submitted (no trimming, truncation or case change) |
| 6.2.9 | 2 | Passwords of at least 64 characters are permitted. | ✅ Pass | Up to 128 characters accepted (`PASSWORD_MAX_LENGTH`) |
| 6.2.10 | 2 | A user's password stays valid until it is discovered to be compromised or the user rotates it. The application must not require periodic… | ✅ Pass | No password expiry or forced rotation |
| 6.2.11 | 2 | The documented list of context specific words is used to prevent easy to guess passwords being created. | ✅ Pass | Context words + username rejected anywhere in the password |
| 6.2.12 | 2 | Passwords submitted during account registration or password changes are checked against a set of breached passwords. | ⚠️ Partial | Offline breach-derived list (SecLists, from real leaks); no live breached-password API (e.g. HIBP k-anonymity) yet |
| 6.3.1 | 1 | Controls to prevent attacks such as credential stuffing and password brute force are implemented according to the application's security… | ✅ Pass | 5 failures/username and 20/IP per 15 min → 15-min block. Proof F11 |
| 6.3.2 | 1 | Default user accounts (e.g., "root", "admin", or "sa") are not present in the application or are disabled. | ✅ Pass | No root/admin/sa accounts. Course demo accounts are created only when `IRONPEAK_DEMO_DATA=1` is set on first run (app.py `init_db`) |
| 6.3.3 | 2 | Either a multi-factor authentication mechanism or a combination of single-factor authentication mechanisms, must be used in order to access the… | ⚠️ Partial | TOTP MFA mandatory for trainers (privileged role, health data). Members are single-factor |
| 6.3.4 | 2 | Verify that, if the application includes multiple authentication pathways, there are no undocumented pathways and that security controls and… | ✅ Pass | Web and API logins share `authenticate()`; the API also requires `totp` for trainers. Documented in SECURITY.md §1.1 |
| 6.3.5 | 3 | Users are notified of suspicious authentication attempts (successful or unsuccessful). This may include authentication attempts from an unusual… | ❌ Not met | No notification of suspicious logins (L3) |
| 6.3.6 | 3 | Email is not used as either a single-factor or multi-factor authentication mechanism. | ✅ Pass | Email is not used for authentication at all |
| 6.3.7 | 3 | Users are notified after updates to authentication details, such as credential resets or modification of the username or email address. | ❌ Not met | No notification after credential changes (L3); events are logged only |
| 6.3.8 | 3 | Valid users cannot be deduced from failed authentication challenges, such as by basing on error messages, HTTP response codes, or different… | ✅ Pass | Same message for unknown user / wrong password, dummy Argon2 verify for timing, generic `/forgot` reply, same 403 for missing/forbidden API ids |
| 6.4.1 | 1 | System generated initial passwords or activation codes are securely randomly generated, follow the existing password policy, and expire after a… | ➖ N/A | No system-generated initial passwords; users choose their own at registration |
| 6.4.2 | 1 | Password hints or knowledge-based authentication (so-called "secret questions") are not present. | ✅ Pass | No password hints or security questions |
| 6.4.3 | 2 | A secure process for resetting a forgotten password is implemented, that does not bypass any enabled multi-factor authentication mechanisms. | ✅ Pass | Reset via SMS OTP sets the password only; trainers still need TOTP at next login (app.py `reset`) |
| 6.4.4 | 2 | If a multi-factor authentication factor is lost, evidence of identity proofing is performed at the same level as during enrollment. | ❌ Not met | No self-service recovery for a lost authenticator; an operator clears `totp_secret` after identity check (process documented in SECURITY.md §6) |
| 6.4.5 | 3 | Renewal instructions for authentication mechanisms which expire are sent with enough time to be carried out before the old authentication… | ➖ N/A | No expiring authenticators |
| 6.4.6 | 3 | Administrative users can initiate the password reset process for the user, but that this does not allow them to change or choose the user's… | ➖ N/A | No administrator role |
| 6.5.1 | 2 | Lookup secrets, out-of-band authentication requests or codes, and time-based one-time passwords (TOTPs) are only successfully usable once. | ✅ Pass | TOTP replay guard (`totp_last_step`); reset OTP cleared after use. Proof F18 |
| 6.5.2 | 2 | Verify that, when being stored in the application's backend, lookup secrets with less than 112 bits of entropy (19 random alphanumeric characters… | ➖ N/A | No lookup secrets (recovery codes). The reset OTP is stored as HMAC-SHA256 keyed with SECRET_KEY |
| 6.5.3 | 2 | Lookup secrets, out-of-band authentication code, and time-based one-time password seeds, are generated using a Cryptographically Secure… | ✅ Pass | `secrets.randbelow()` for OTPs; `pyotp.random_base32()` (uses `secrets`) for TOTP seeds |
| 6.5.4 | 2 | Lookup secrets and out-of-band authentication codes have a minimum of 20 bits of entropy (typically 4 random alphanumeric characters or 6 random… | ✅ Pass | 6-digit codes (≈ 20 bits) |
| 6.5.5 | 2 | Out-of-band authentication requests, codes, or tokens, as well as time-based one-time passwords (TOTPs) have a defined lifetime. Out of band… | ✅ Pass | Reset OTP 10 min; TOTP 30-s step, ±1 step drift |
| 6.5.6 | 3 | Any authentication factor (including physical devices) can be revoked in case of theft or other loss. | ⚠️ Partial | TOTP can be revoked by an operator only; no self-service (L3) |
| 6.5.7 | 3 | Biometric authentication mechanisms are only used as secondary factors together with either something you have or something you know. | ➖ N/A | No biometrics |
| 6.5.8 | 3 | Time-based one-time passwords (TOTPs) are checked based on a time source from a trusted service and not from an untrusted or client provided time. | ✅ Pass | TOTP verified against the server clock (`time.time()`), never a client-supplied time |
| 6.6.1 | 2 | Authentication mechanisms using the Public Switched Telephone Network (PSTN) to deliver One-time Passwords (OTPs) via phone or SMS are offered… | ⚠️ Partial | SMS OTP is used only for password reset (not as MFA); phone numbers are not verified at registration |
| 6.6.2 | 2 | Out-of-band authentication requests, codes, or tokens are bound to the original authentication request for which they were generated and are not… | ✅ Pass | OTP stored on the user who requested it and accepted only for that username |
| 6.6.3 | 2 | A code based out-of-band authentication mechanism is protected against brute force attacks by using rate limiting. Consider also using a code with… | ✅ Pass | 3 attempts per code, 1 SMS/user/min, 5 requests/IP/15 min. Proofs F03, F27 |
| 6.6.4 | 3 | Verify that, where push notifications are used for multi-factor authentication, rate limiting is used to prevent push bombing attacks. Number… | ➖ N/A | No push notifications |
| 6.7.1 | 3 | The certificates used to verify cryptographic authentication assertions are stored in a way protects them from modification. | ➖ N/A | No cryptographic authenticators / certificates |
| 6.7.2 | 3 | The challenge nonce is at least 64 bits in length, and statistically unique or unique over the lifetime of the cryptographic device. | ➖ N/A | No challenge-response authenticators |
| 6.8.1 | 2 | Verify that, if the application supports multiple identity providers (IdPs), the user's identity cannot be spoofed via another supported identity… | ➖ N/A | No external identity providers |
| 6.8.2 | 2 | The presence and integrity of digital signatures on authentication assertions (for example on JWTs or SAML assertions) are always validated,… | ➖ N/A | No JWT/SAML assertions |
| 6.8.3 | 2 | SAML assertions are uniquely processed and used only once within the validity period to prevent replay attacks. | ➖ N/A | No SAML |
| 6.8.4 | 2 | Verify that, if an application uses a separate Identity Provider (IdP) and expects specific authentication strength, methods, or recentness for… | ➖ N/A | No external IdP |

## V7 Session Management

| ID | L | Requirement (ASVS 5.0 text, shortened) | Status | Evidence |
|---|---|---|---|---|
| 7.1.1 | 2 | The user's session inactivity timeout and absolute maximum session lifetime are documented, are appropriate in combination with other controls,… | ✅ Pass | SECURITY.md §2: 15-min inactivity, 8-h absolute; MFA required for trainers |
| 7.1.2 | 2 | The documentation defines how many concurrent (parallel) sessions are allowed for one account as well as the intended behaviors and actions to be… | ✅ Pass | SECURITY.md §2: concurrent sessions allowed; users can list and end them on /account |
| 7.1.3 | 2 | All systems that create and manage user sessions as part of a federated identity management ecosystem (such as SSO systems) are documented along… | ➖ N/A | No SSO / federation |
| 7.2.1 | 1 | The application performs all session token verification using a trusted, backend service. | ✅ Pass | Every request looks the session id up server-side in `load_session()` (app.py:397) |
| 7.2.2 | 1 | The application uses either self-contained or reference tokens that are dynamically generated for session management, i.e. not using static API… | ✅ Pass | Dynamically generated reference tokens; no static API keys |
| 7.2.3 | 1 | If reference tokens are used to represent user sessions, they are unique and generated using a cryptographically secure pseudo-random number… | ✅ Pass | `secrets.token_urlsafe(32)` = 256 bits; stored as SHA-256 (app.py:375) |
| 7.2.4 | 1 | The application generates a new session token on user authentication, including re-authentication, and terminates the current session token. | ✅ Pass | `start_session()` deletes the old id and issues a new one at login, after TOTP and after password change. Day 4 proof 8 |
| 7.3.1 | 2 | There is an inactivity timeout such that re-authentication is enforced according to risk analysis and documented security decisions. | ✅ Pass | 15-minute idle timeout (app.py:68, 414). Proof F14 |
| 7.3.2 | 2 | There is an absolute maximum session lifetime such that re-authentication is enforced according to risk analysis and documented security decisions. | ✅ Pass | 8-hour absolute lifetime (app.py:69, 414) |
| 7.4.1 | 1 | When session termination is triggered (such as logout or expiration), the application disallows any further use of the session. For reference… | ✅ Pass | Logout/expiry delete the server-side row; a replayed cookie is rejected. Proof F13 |
| 7.4.2 | 1 | The application terminates all active sessions when a user account is disabled or deleted (such as an employee leaving the company). | ✅ Pass | If a user row is removed, `load_session()` ends the session on the next request |
| 7.4.3 | 2 | The application gives the option to terminate all other active sessions after a successful change or removal of any authentication factor… | ✅ Pass | Password change and reset terminate all of the user's sessions automatically (app.py:800, 910) |
| 7.4.4 | 2 | All pages that require authentication have easy and visible access to logout functionality. | ✅ Pass | Logout button in the header of every authenticated page; 'Cancel and sign out' on the MFA page |
| 7.4.5 | 2 | Application administrators are able to terminate active sessions for an individual user or for all users. | ⚠️ Partial | No admin UI; operators can end sessions with `DELETE FROM sessions [WHERE user_id=?]` |
| 7.5.1 | 2 | The application requires full re-authentication before allowing modifications to sensitive account attributes which may affect authentication such… | ✅ Pass | Password change requires the current password |
| 7.5.2 | 2 | Users are able to view and (having authenticated again with at least one factor) terminate any or all currently active sessions. | ✅ Pass | /account lists active sessions; 'Sign out other sessions' requires the password |
| 7.5.3 | 3 | The application requires further authentication with at least one factor or secondary verification before performing highly sensitive transactions… | ❌ Not met | No step-up authentication for individual transactions (L3) |
| 7.6.1 | 2 | Session lifetime and termination between Relying Parties (RPs) and Identity Providers (IdPs) behave as documented, requiring re-authentication as… | ➖ N/A | No federation |
| 7.6.2 | 2 | Creation of a session requires either the user's consent or an explicit action, preventing the creation of new application sessions without user… | ➖ N/A | No federation / silent session creation |

## V8 Authorization

| ID | L | Requirement (ASVS 5.0 text, shortened) | Status | Evidence |
|---|---|---|---|---|
| 8.1.1 | 1 | Authorization documentation defines rules for restricting function-level and data-specific access based on consumer permissions and resource… | ✅ Pass | Authorisation matrix in SECURITY.md §3 |
| 8.1.2 | 2 | Authorization documentation defines rules for field-level access restrictions (both read and write) based on consumer permissions and resource… | ✅ Pass | Field-level rules in SECURITY.md §3 (goals/health_notes vs workout_plan, API DTO) |
| 8.1.3 | 3 | The application's documentation defines the environmental and contextual attributes (including but not limited to, time of day, user location, IP… | ➖ N/A | No contextual (time/location) access rules |
| 8.1.4 | 3 | Authentication and authorization documentation defines how environmental and contextual factors are used in decision-making, in addition to… | ➖ N/A | No contextual access rules |
| 8.2.1 | 1 | The application ensures that function-level access is restricted to consumers with explicit permissions. | ✅ Pass | `login_required(role)` checks the role read from the database. Proofs F15, F17 |
| 8.2.2 | 1 | The application ensures that data-specific access is restricted to consumers with explicit permissions to specific data items to mitigate insecure… | ✅ Pass | Ownership checks on /trainer/plan and the member API. Proofs F04, F06 |
| 8.2.3 | 2 | The application ensures that field-level access is restricted to consumers with explicit permissions to specific fields to mitigate broken object… | ✅ Pass | Members cannot write workout_plan, trainers cannot write health notes; API DTO omits secrets and masks phone |
| 8.2.4 | 3 | Adaptive security controls based on a consumer's environmental and contextual attributes (such as time of day, location, IP address, or device)… | ❌ Not met | No adaptive/contextual controls (L3) |
| 8.3.1 | 1 | The application enforces authorization rules at a trusted service layer and doesn't rely on controls that an untrusted consumer could manipulate,… | ✅ Pass | All decisions use `g.user` loaded from the DB; cookie contents ignored. Proof F15 |
| 8.3.2 | 3 | Changes to values on which authorization decisions are made are applied immediately. Where changes cannot be applied immediately, (such as when… | ✅ Pass | Role read from the DB on every request, so changes apply immediately |
| 8.3.3 | 3 | Access to an object is based on the originating subject's (e.g. consumer's) permissions, not on the permissions of any intermediary or service… | ➖ N/A | No intermediary services act on the user's behalf |
| 8.4.1 | 2 | Multi-tenant applications use cross-tenant controls to ensure consumer operations will never affect tenants with which they do not have… | ➖ N/A | Single tenant |
| 8.4.2 | 3 | Access to administrative interfaces incorporates multiple layers of security, including continuous consumer identity verification, device security… | ➖ N/A | No administrative interface |

## V13 Configuration

| ID | L | Requirement (ASVS 5.0 text, shortened) | Status | Evidence |
|---|---|---|---|---|
| 13.1.1 | 2 | All communication needs for the application are documented. This must include external services which the application relies upon and cases where… | ✅ Pass | SECURITY.md §6: SQLite file + SMS gateway only; no other outbound communication |
| 13.1.2 | 3 | For each service the application uses, the documentation defines the maximum number of concurrent connections (e.g., connection pool limits) and… | ❌ Not met | Connection limits not documented (L3) |
| 13.1.3 | 3 | The application documentation defines resource‑management strategies for every external system or service it uses (e.g., databases, file handles,… | ⚠️ Partial | SQLite lock timeout (5 s) documented; no full resource-management plan (L3) |
| 13.1.4 | 3 | The application's documentation defines the secrets that are critical for the security of the application and a schedule for rotating them, based… | ✅ Pass | SECURITY.md §6 lists SECRET_KEY, SMS_API_KEY, TOTP seeds with rotation schedule |
| 13.2.1 | 2 | Communications between backend application components that don't support the application's standard user session mechanism, including APIs,… | ➖ N/A | Single process; no backend-to-backend communication |
| 13.2.2 | 2 | Communications between backend application components, including local or operating system services, APIs, middleware, and data layers, are… | ✅ Pass | SQLite file opened only by the app's OS user (`0600`, umask 077) |
| 13.2.3 | 2 | If a credential has to be used for service authentication, the credential being used by the consumer is not a default credential (e.g., root/root… | ➖ N/A | No service credentials used |
| 13.2.4 | 2 | An allowlist is used to define the external resources or systems with which the application is permitted to communicate (e.g., for outbound… | ✅ Pass | The app makes no outbound requests; browser restricted by CSP `default-src 'self'` |
| 13.2.5 | 2 | The web or application server is configured with an allowlist of resources or systems to which the server can send requests or load data or files… | ✅ Pass | No server-side fetching of URLs or remote resources |
| 13.2.6 | 3 | Where the application connects to separate services, it follows the documented configuration for each connection, such as maximum parallel… | ➖ N/A | No separate services |
| 13.3.1 | 2 | A secrets management solution, such as a key vault, is used to securely create, store, control access to, and destroy backend secrets. These could… | ⚠️ Partial | Secrets only in environment variables (never in code/Git, enforced by gitleaks); no vault |
| 13.3.2 | 2 | Access to secret assets adheres to the principle of least privilege. | ✅ Pass | Secrets live only in the process environment; DB/log files owner-only; `.env` git-ignored |
| 13.3.3 | 3 | All cryptographic operations are performed using an isolated security module (such as a vault or hardware security module) to securely manage and… | ❌ Not met | No HSM / isolated crypto module (L3) |
| 13.3.4 | 3 | Secrets are configured to expire and be rotated based on the application's documentation. | ⚠️ Partial | Rotation schedule documented (SECURITY.md §6); not automated |
| 13.4.1 | 1 | The application is deployed either without any source control metadata, including the .git or .svn folders, or in a way that these folders are… | ✅ Pass | `.dockerignore` excludes `.git`; `Dockerfile.fixed` copies only app files |
| 13.4.2 | 2 | Debug modes are disabled for all components in production environments to prevent exposure of debugging features and information leakage. | ✅ Pass | `app.run(debug=False)` (app.py:1098); no debugger. Proof F19 |
| 13.4.3 | 2 | Web servers do not expose directory listings to clients unless explicitly intended. | ✅ Pass | No static file serving, so no directory listings |
| 13.4.4 | 2 | Using the HTTP TRACE method is not supported in production environments, to avoid potential information leakage. | ✅ Pass | TRACE returns 405 (verified with curl against the running app) |
| 13.4.5 | 2 | Documentation (such as for internal APIs) and monitoring endpoints are not exposed unless explicitly intended. | ✅ Pass | No documentation or monitoring endpoints exposed |
| 13.4.6 | 3 | The application does not expose detailed version information of backend components. | ✅ Pass | `Server: IronPeak` (no Werkzeug/Python versions); generic error pages |
| 13.4.7 | 3 | The web tier is configured to only serve files with specific file extensions to prevent unintentional information, configuration, and source code… | ✅ Pass | No static file handler; only rendered templates are served |

## V14 Data Protection

| ID | L | Requirement (ASVS 5.0 text, shortened) | Status | Evidence |
|---|---|---|---|---|
| 14.1.1 | 2 | All sensitive data created and processed by the application has been identified and classified into protection levels. This includes data that is… | ✅ Pass | Data classification table in SECURITY.md §4 |
| 14.1.2 | 2 | All sensitive data protection levels have a documented set of protection requirements. This must include (but not be limited to) requirements… | ✅ Pass | Protection requirements per class in SECURITY.md §4 |
| 14.2.1 | 1 | Sensitive data is only sent to the server in the HTTP message body or header fields, and that the URL and query string do not contain sensitive… | ✅ Pass | Credentials, OTPs and health data sent only in POST bodies; account messages use fixed codes |
| 14.2.2 | 2 | The application prevents sensitive data from being cached in server components, such as load balancers and application caches, or ensures that the… | ✅ Pass | `Cache-Control: no-store` on every response (app.py:547) |
| 14.2.3 | 2 | Defined sensitive data is not sent to untrusted parties (e.g., user trackers) to prevent unwanted collection of data outside of the application's… | ✅ Pass | No third-party scripts/trackers; CSP `default-src 'self'`; `Referrer-Policy: no-referrer` |
| 14.2.4 | 2 | Controls around sensitive data related to encryption, integrity verification, retention, how the data is to be logged, access controls around… | ⚠️ Partial | Access, logging and caching controls in place; SQLite (health notes, TOTP seeds) not encrypted at rest |
| 14.2.5 | 3 | Caching mechanisms are configured to only cache responses which have the expected content type for that resource and do not contain sensitive,… | ✅ Pass | Nothing is cacheable (`no-store`) |
| 14.2.6 | 3 | The application only returns the minimum required sensitive data for the application's functionality. For example, only returning some of the… | ✅ Pass | Pages select only needed columns; API DTO masks phone and omits secrets. Proof F06 |
| 14.2.7 | 3 | Sensitive information is subject to data retention classification, ensuring that outdated or unnecessary data is deleted automatically, on a… | ❌ Not met | No retention policy / automatic deletion of old data (L3) |
| 14.2.8 | 3 | Sensitive information is removed from the metadata of user-submitted files unless storage is consented to by the user. | ➖ N/A | No file uploads |
| 14.3.1 | 1 | Authenticated data is cleared from client storage, such as the browser DOM, after the client or session is terminated. The 'Clear-Site-Data' HTTP… | ✅ Pass | Logout sends `Clear-Site-Data: "cache", "cookies", "storage"` and deletes the cookie |
| 14.3.2 | 2 | The application sets sufficient anti-caching HTTP response header fields (i.e., Cache-Control: no-store) so that sensitive data is not cached in… | ✅ Pass | `Cache-Control: no-store` on all responses. Proof F20 |
| 14.3.3 | 2 | Data stored in browser storage (such as localStorage, sessionStorage, IndexedDB, or cookies) does not contain sensitive data, with the exception… | ✅ Pass | Cookie holds only the random session id and CSRF token; no localStorage use |

## V16 Security Logging and Error Handling

| ID | L | Requirement (ASVS 5.0 text, shortened) | Status | Evidence |
|---|---|---|---|---|
| 16.1.1 | 2 | An inventory exists documenting the logging performed at each layer of the application's technology stack, what events are being logged, log… | ✅ Pass | Logging inventory in SECURITY.md §5 |
| 16.2.1 | 2 | Each log entry includes necessary metadata (such as when, where, who, what) that would allow for a detailed investigation of the timeline when an… | ✅ Pass | Each event has ts, event, outcome, user_id, ip, method, path, user_agent, details |
| 16.2.2 | 2 | Time sources for all logging components are synchronized, and that timestamps in security event metadata use UTC or include an explicit time zone… | ✅ Pass | UTC ISO-8601 timestamps with `+00:00` |
| 16.2.3 | 2 | The application only stores or broadcasts logs to the files and services that are documented in the log inventory. | ✅ Pass | Logs go only to the destinations in SECURITY.md §5 |
| 16.2.4 | 2 | Logs can be read and correlated by the log processor that is in use, preferably by using a common logging format. | ✅ Pass | One JSON object per line in logs/security.log |
| 16.2.5 | 2 | When logging sensitive data, the application enforces logging based on the data's protection level. For example, it may not be allowed to log… | ✅ Pass | No passwords, codes, session ids or health data in logs. Proof F24 |
| 16.3.1 | 2 | All authentication operations are logged, including successful and unsuccessful attempts. Additional metadata, such as the type of authentication… | ✅ Pass | Successful and failed logins, MFA, API logins, re-authentication all logged. Proof F24 |
| 16.3.2 | 2 | Failed authorization attempts are logged. For L3, this must include logging all authorization decisions, including logging when sensitive data is… | ✅ Pass | UNAUTHORIZED_ROLE_ACCESS, BOLA_ATTEMPT_BLOCKED, API_IDOR_BLOCKED, ACCESS_DENIED_UNAUTHENTICATED |
| 16.3.3 | 2 | The application logs the security events that are defined in the documentation and also logs attempts to bypass the security controls, such as… | ✅ Pass | CSRF failures, throttling, oversized requests and validation failures logged |
| 16.3.4 | 2 | The application logs unexpected errors and security control failures such as backend TLS failures. | ✅ Pass | Last-resort handler logs UNHANDLED_ERROR + stack trace to logs/error.log |
| 16.4.1 | 2 | All logging components appropriately encode data to prevent log injection. | ✅ Pass | `clean_for_log()` strips CR/LF/control chars; JSON encoding. Proof F25 |
| 16.4.2 | 2 | Logs are protected from unauthorized access and cannot be modified. | ✅ Pass | audit_logs append-only (UPDATE/DELETE triggers abort); log dir 0700, files 0600 |
| 16.4.3 | 2 | Logs are securely transmitted to a logically separate system for analysis, detection, alerting, and escalation. The aim is to ensure that if the… | ❌ Not met | Logs are not shipped to a separate system (no SIEM) |
| 16.5.1 | 2 | A generic message is returned to the consumer when an unexpected or security-sensitive error occurs, ensuring no exposure of sensitive internal… | ✅ Pass | Generic error pages for 4xx/5xx; no SQL or stack traces. Proof F07 |
| 16.5.2 | 2 | The application continues to operate securely when external resource access fails, for example, by using patterns such as circuit breakers or… | ⚠️ Partial | SQLite busy timeout; a failed audit-table write is logged without breaking the request. No circuit breaker for the (mock) SMS gateway |
| 16.5.3 | 2 | The application fails gracefully and securely, including when an exception occurs, preventing fail-open conditions such as processing a… | ✅ Pass | Fail closed: any exception → 500, no session created; authorisation denies by default |
| 16.5.4 | 3 | A "last resort" error handler is defined which will catch all unhandled exceptions. This is both to avoid losing error details that must go to log… | ✅ Pass | `@app.errorhandler(Exception)` last-resort handler (app.py:572) |

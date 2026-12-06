# PortaKey
A browser console WebAuthn software shim for registering and signing in with portable, nonhardware tied passkeys. Intercepts navigator.credentials to export standalone, copy-and-paste .js login scripts you can store in an offline password manager like KeePass no physical security key or OS biometrics required.

When you register a passkey on a site, the shim generates a standalone, copy-and-paste `.js` login script containing that credential. You can store that script as a secure note or file attachment in an offline password manager (such as KeePass or KeePassXC) and paste it into any desktop browser's DevTools Console whenever you need to sign in.

> [!CAUTION]
> **Treat generated passkey scripts like plaintext passwords.** While the shim source itself contains no keys or secrets and is safe to share, every exported `.js` login script embeds your **private key (JWK) in plaintext**. Store exported scripts only in an encrypted vault, and keep in mind that software passkeys do not provide the non-exportable hardware isolation of a physical FIDO2 security key or OS enclave.

## Prerequisites

- **Secure context:** Target sites must be served over `https://` (or `localhost` during development), as both `navigator.credentials` and the Web Crypto API (`crypto.subtle`) require a secure context.
- **Desktop browser with DevTools:** A modern desktop browser supporting Web Crypto (`ECDSA` P-256) and a JavaScript Console. *(Currently only tested on **Brave (Chromium)**; see [Tested Environments](#tested-environments).)*
- **Encrypted storage:** An offline password manager or encrypted vault (e.g., KeePass, KeePassXC) to store your generated `.js` login scripts.

## Quick Start

### 1. Register a passkey

1. Navigate to the passkey registration page on the target site.
2. Open your browser's DevTools and switch to the **Console** tab (`F12` or `Ctrl+Shift+J` on Windows/Linux; `Cmd+Option+J` on macOS in Chrome/Edge/Brave).
3. Copy the contents of [`main.js`](./main.js), paste it into the Console, and press **Enter**.
4. Click the site's **Create passkey** button.
5. The Console will print a standalone portable login script for that account. Export and save it into your encrypted vault, then clear temporary browser storage:

```js
// Save as passkey-<rpId>.js (or copy directly to clipboard in DevTools)
__waShim.download()
// copy(__waShim.exportScript())

// Remove the temporary private key from localStorage once safely vaulted
__waShim.clear()
```

> [!TIP]
> **Browser blocked pasting into the Console?** Modern versions of Chrome, Edge, Brave, and Firefox block pasting on fresh profiles with a self-XSS warning. Type `allow pasting` in the Console, press **Enter**, and then paste the script again.

<details>
<summary>DevTools Console keyboard shortcuts by browser</summary>

| Browser | Windows / Linux | macOS | Notes |
| :--- | :--- | :--- | :--- |
| Chrome / Edge / Brave | `Ctrl+Shift+J` (or `F12`) | `Cmd+Option+J` | Opens directly to the Console tab |
| Firefox | `Ctrl+Shift+K` (or `F12`) | `Cmd+Option+K` | Opens the Web Console |
| Safari | — | `Cmd+Option+C` | Enable **Safari → Settings → Advanced → Show features for web developers** first |

</details>

### 2. Sign in later

1. Open the site's login page and open the DevTools **Console**.
2. Paste your saved portable passkey `.js` script from your vault and press **Enter**.
3. Click **Sign in with passkey**.
4. Once logged in, clear `localStorage` so the private key does not remain in your browser profile:

```js
localStorage.removeItem('__wa_shim_v8')
```

> [!NOTE]
> The standalone portable login script does not expose `window.__waShim`, so use `localStorage.removeItem('__wa_shim_v8')` to wipe temporary storage after signing in.

## Console Commands

When the main shim is loaded, helper commands are exposed via `window.__waShim`. Commands that accept an optional `rpId` let you filter exports to a specific relying party domain.

| Command | Behavior | Notes |
| :--- | :--- | :--- |
| `__waShim.download(rpId?)` | Downloads the most recently created passkey as `passkey-<rpId>.js` | Recommended when storing credentials as encrypted vault attachments |
| `copy(__waShim.exportScript(rpId?))` | Copies the latest portable passkey script straight to your clipboard | Uses the browser DevTools built-in `copy()` Console utility |
| `__waShim.list()` | Prints a table (`rpId`, `userName`, `createdAt`, `signCount`) of credentials currently in `localStorage` | Useful for verifying whether anything still needs to be exported or cleared |
| `__waShim.clear()` | Deletes the `__wa_shim_v8` `localStorage` entry for the current origin | Removes shim data only; does not touch cookies or log you out |
| `__waShim.downloadAll(rpId?)` | Downloads all stored credentials for this origin as `passkey-bundle.js` (or `passkey-<rpId>.js` if only one) | Handy when managing multiple passkeys on a single site |
| `__waShim.exportAll(rpId?)` | Prints and returns a bundled login script containing all stored credentials | Wrap with `copy(__waShim.exportAll())` to copy directly |
| `__waShim.exportJson()` | Returns the raw stored credentials array as formatted JSON | Useful for programmatic backups or migrating between origins |
| `__waShim.importJson(json)` | Imports a raw JSON credential array into `localStorage` | Restores a backup previously created with `exportJson()` |

## Security & Threat Model

- **Shim source vs. generated output:** The shim source code contains no keys or secrets and is safe to inspect or share. By contrast, each generated `.js` login script embeds the credential's private key in plaintext JWK format—anyone who obtains that file can authenticate as you on that origin.
- **Software vs. hardware isolation:** Because the private key is generated and handled in JavaScript via Web Crypto, it does not receive the hardware-backed, non-exportable protection of a physical USB security key, TPM, or OS biometric enclave. Use this workflow only when credential portability and offline vault storage match your threat model.
- **Temporary `localStorage` persistence:** Both the main shim (during registration) and the generated portable login script (during sign-in) write credential data—including the private key JWK—to `localStorage` under `__wa_shim_v8`. Any script running on the same origin, including malicious browser extensions or XSS payloads, can read `localStorage` until it is cleared.

> [!WARNING]
> **Always clear `localStorage` after registering or signing in.** Leaving `__wa_shim_v8` populated leaves your private key sitting on disk inside your browser profile. Run `__waShim.clear()` (after registration) or `localStorage.removeItem('__wa_shim_v8')` (after signing in with a portable script) before closing DevTools.

## Tested Environments

This script has only been tested in the following setup:

- **Browser:** Brave (Chromium). Other Chromium-based browsers, Firefox, and Safari may work since the shim relies on standard Web Crypto and `Proxy` APIs, but they have not been verified.
- **Sites:** Gmail, Telegram, and standalone WebAuthn test sites. Compatibility with other websites has not been tested and may vary depending on their WebAuthn implementation, iframe usage, or attestation requirements.

## Limitations & Troubleshooting

- **Cross-origin iframes:** The browser's Same-Origin Policy prevents the shim from automatically patching cross-origin iframes. If a site executes its passkey prompt inside one, select that iframe from the **JavaScript execution context** dropdown at the top-left of the DevTools Console before pasting the shim or login script.
- **Strict hardware attestation:** Consumer sites generally use `attestation: "none"` and accept software-generated passkeys without issue. Enterprise SSO setups that require direct hardware attestation (proving the key originated from a specific physical device model, rather than a zeroed AAGUID) will reject credentials produced by this shim.
- **Algorithm support (`ES256` only):** Credentials are generated exclusively as `ECDSA` P-256 (`COSE` algorithm `-7`). Sites that strictly require `RS256` or `EdDSA` without accepting `ES256` are not supported.
- **Static sign counter in portable scripts:** Each exported login script embeds the credential's initial `cnt` value (`1`, incremented to `2` on assertion). Because the saved file is not updated after each login, reusing the same portable script across fresh browser sessions will reuse the same sign count. Most consumer sites ignore sign counts for platform passkeys, though strict relying parties with clone detection enabled may flag it.
- **Session-scoped injection:** Because the script is pasted into the Console, its API hooks exist only until the page reloads or navigates away. Re-paste the shim (or your portable login script) if a login flow performs a full page reload before invoking WebAuthn.

## How It Works

The shim intercepts WebAuthn calls at the JavaScript API layer, performs `ES256` key generation and signing using the browser's native Web Crypto API, encodes standard CBOR/COSE WebAuthn responses, and returns `Proxy`-wrapped credential objects that satisfy native prototype checks.

<details>
<summary>Expand technical implementation details</summary>

- **API hooking:** Overrides `navigator.credentials.create` and `navigator.credentials.get` on the main window (spoofing `.toString()` to appear as `[native code]`) and patches same-origin iframes on load and dynamically via a `MutationObserver`. Also stubs `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()` and `isConditionalMediationAvailable()` to resolve `true`.
- **Cryptography:** Uses the browser's native Web Crypto API (`crypto.subtle`) to generate an `ECDSA` P-256 (`ES256`) keypair and `crypto.getRandomValues()` for a 32-byte credential ID. Signatures are converted from WebCrypto's raw 64-byte IEEE P1363 format to ASN.1 DER.
- **WebAuthn encoding:** Encodes the public key as a COSE key (`kty: 2`, `alg: -7`, `crv: 1`) and wraps `authenticatorData` (`UP`, `UV`, and `AT` flags with a zeroed 16-byte AAGUID) into a CBOR `attestationObject` using `fmt: "none"`. Also exports the public key in SPKI format for `response.getPublicKey()`, reports `['internal']` for `getTransports()`, and supports the `credProps` (`rk: true`) extension.
- **Proxy wrappers:** Returned `PublicKeyCredential`, `AuthenticatorAttestationResponse`, and `AuthenticatorAssertionResponse` objects are wrapped in `Proxy` traps (`get`, `getOwnPropertyDescriptor`, `ownKeys`) over the native prototypes, with WebAuthn Level 3 `toJSON()` support. This passes `instanceof` checks while preventing V8 internal slot errors when sites inspect returned objects.

</details>

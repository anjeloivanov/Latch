# Latch

Latch is a local Windows desktop app for KeePass KDBX vaults. It opens and creates databases protected by a master password, an optional key file, and optional YubiKey HMAC-SHA1 challenge-response.

## Run

Install Node.js 22.12 or newer, then run:

```powershell
npm install
npm run dev
```

`npm run dev` opens the Electron desktop app. The Vite page at `http://127.0.0.1:5173/` is only a browser preview; it cannot communicate with a YubiKey.

## YubiKey

Install the YubiKey Manager CLI (`ykman.exe`), not only Yubico Authenticator. Latch checks the standard Windows CLI install folders, per-user Python `Scripts` folders, and then falls back to `PATH`. If Latch reports that `ykman.exe` is missing, install the CLI or add its folder to `PATH`, then restart Latch. It uses the documented `ykman otp calculate` operation for OTP slot 1 or 2. Select the same HMAC-SHA1 challenge-response slot configured for the KDBX vault.

Do not configure a new slot on a key that already protects a vault: programming a slot can replace its existing OTP configuration. Latch does not provision or modify YubiKeys.

## Current Scope

- Opens KDBX 3 and KDBX 4 vaults using a master password, optional key file, and optional YubiKey challenge-response.
- Creates KDBX 4 vaults and can generate a KeePass-compatible key file or use an existing key file.
- Changes or removes a vault's master password, key file, or YubiKey challenge-response requirement. Credential changes create a timestamped backup beside the KDBX file; they do not program YubiKey slots.
- Argon2 KDF support is for version 1.3. Vaults requiring another Argon2 version are not supported yet.
- Existing entries can be searched, viewed, revealed, and copied; new entries can be added and saved to the opened KDBX. Editing existing entries is not supported yet.
- New entries can include a Base32 TOTP seed or `otpauth://` URI.
- Password and passphrase generators use Web Crypto and show an estimated quality, character sets or word count, and entropy. These entropy-based quality estimates assume independent random selection.
- Displays and copies RFC 6238 TOTP codes from `otpauth://` URIs, KeePassXC `TOTP Seed` / `TOTP Settings`, KeePass2 `TimeOtp-*`, and KeeOTP fields.
- A TOTP seed stored in the same vault is convenient but is not an independent second factor from that vault.
- Latch remembers and preselects the last opened vault, and remembers the selected YubiKey slot.
- The vault always locks after 10 minutes of inactivity. Copied username/password clearing and TOTP clipboard clearing can be configured separately in Settings; both clipboard timers default to 15 seconds.
- Quick unlock is opt-in and enrolls only after a full-password unlock used YubiKey challenge-response. It stores the master password using Electron `safeStorage` (Windows DPAPI), checks the last three characters only after an inactivity lock, and still requires the database's YubiKey challenge-response. Starting or reopening Latch and manually locking the vault always require the full master password; quick unlock is not offered before an inactivity lock. The three-character check is a convenience gate, not a standalone security factor. Windows DPAPI protects against other Windows accounts, not other apps running as the same user.
- Vault data is processed locally. Latch does not sync or upload vault contents.

## Windows installer

Run `npm run package:msi` on Windows to build the app and create an MSI installer in `release/`. The installer uses a guided setup flow with per-user or per-machine installation scope; choosing per-machine also allows changing the install location. A desktop shortcut is created on a fresh install, and the final setup screen lets you launch Latch. The installer does not bundle YubiKey Manager CLI; install that separately to use YubiKey challenge-response.

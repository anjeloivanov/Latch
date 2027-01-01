import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { argon2d, argon2id } from 'hash-wasm'
import type * as OTPAuthTypes from 'otpauth'
import {
  ArrowUpRight,
  Check,
  Copy,
  Eye,
  EyeOff,
  FileKey,
  Fingerprint,
  Folder,
  History,
  KeyRound,
  LockKeyhole,
  LogOut,
  Plus,
  RefreshCw,
  Save,
  Search,
  Settings2,
  ShieldCheck,
  X,
} from 'lucide-react'
import { Consts, CryptoEngine, Kdbx, KdbxCredentials, KdbxError, ProtectedValue } from 'kdbxweb'
import type { KdbxEntry, KdbxGroup } from 'kdbxweb'
import {
  describeEntropyQuality,
  estimateEntropyBits,
  generatePassphrase,
  generateSecurePassword,
  passphraseWords,
} from './generator'
import './vault.css'

CryptoEngine.setArgon2Impl(async (password, salt, memory, iterations, length, parallelism, type, version) => {
  if (version !== 0x13) throw new Error('This vault uses an unsupported Argon2 version.')
  const hash = type === 0 ? argon2d : type === 2 ? argon2id : null
  if (!hash) throw new Error('This vault uses an unsupported Argon2 variant.')

  const result = await hash({
    password: new Uint8Array(password),
    salt: new Uint8Array(salt),
    memorySize: memory,
    iterations,
    parallelism,
    hashLength: length,
    outputType: 'binary',
  })
  return result.buffer.slice(result.byteOffset, result.byteOffset + result.byteLength) as ArrayBuffer
})

type VaultEntry = { record: KdbxEntry; groupName: string }
type NewEntryDraft = { title: string; username: string; password: string; totp: string; url: string; notes: string }
type AppPreferences = {
  credentialClipboardSeconds: number
  totpClipboardSeconds: number
  quickUnlockEnabled: boolean
  quickUnlockAvailable: boolean
  yubiKeySlot: '1' | '2'
}

const autoLockTimeoutMs = 10 * 60_000

const defaultPreferences: AppPreferences = {
  credentialClipboardSeconds: 15,
  totpClipboardSeconds: 15,
  quickUnlockEnabled: false,
  quickUnlockAvailable: false,
  yubiKeySlot: '1',
}

const allEntriesGroupId = 'all'

function getRecycleBinGroupIds(database: Kdbx): Set<string> {
  const recycleBinId = database.meta.recycleBinUuid?.id
  if (!recycleBinId) return new Set()
  const recycleBin = database.getGroup(recycleBinId)
  if (!recycleBin) return new Set([recycleBinId])
  const ids = new Set<string>([recycleBin.uuid.id])
  for (const group of recycleBin.allGroups()) ids.add(group.uuid.id)
  return ids
}

function listEntries(database: Kdbx): VaultEntry[] {
  const recycleBinIds = getRecycleBinGroupIds(database)
  return Array.from(database.getDefaultGroup().allEntries())
    .filter((entry) => !entry.parentGroup || !recycleBinIds.has(entry.parentGroup.uuid.id))
    .map((entry) => ({
      record: entry,
      groupName: entry.parentGroup?.name || 'Unfiled',
    }))
}

const characterSets = {
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  numbers: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.<>?',
}

function createEmptyDraft(): NewEntryDraft {
  return { title: '', username: '', password: '', totp: '', url: '', notes: '' }
}

function SettingsDialog({
  preferences,
  onClose,
  onSave,
}: {
  preferences: AppPreferences
  onClose: () => void
  onSave: (preferences: AppPreferences) => Promise<string | null>
}) {
  const [draft, setDraft] = useState(preferences)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  async function submitSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSaving(true)
    const saveError = await onSave(draft)
    setSaving(false)
    if (saveError) setError(saveError)
    else onClose()
  }

  return (
    <div className="entry-dialog-backdrop settings-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}>
      <section className="settings-dialog" role="dialog" aria-modal="true" aria-labelledby="settings-title">
        <header className="entry-dialog-header"><div><p className="eyebrow">LATCH PREFERENCES</p><h2 id="settings-title">Settings</h2></div><button className="icon-button" type="button" onClick={onClose} aria-label="Close settings" title="Close settings"><X size={18} /></button></header>
        <form className="settings-form" onSubmit={submitSettings}>
          <label className="settings-field">Clear copied usernames and passwords after
            <select value={draft.credentialClipboardSeconds} onChange={(event) => setDraft((current) => ({ ...current, credentialClipboardSeconds: Number(event.target.value) }))}>
              <option value={0}>Never</option><option value={5}>5 seconds</option><option value={10}>10 seconds</option><option value={15}>15 seconds</option><option value={30}>30 seconds</option><option value={60}>60 seconds</option>
            </select>
          </label>
          <label className="settings-field">Clear copied TOTP after
            <select value={draft.totpClipboardSeconds} onChange={(event) => setDraft((current) => ({ ...current, totpClipboardSeconds: Number(event.target.value) }))}>
              <option value={0}>Never</option><option value={5}>5 seconds</option><option value={10}>10 seconds</option><option value={15}>15 seconds</option><option value={30}>30 seconds</option><option value={60}>60 seconds</option>
            </select>
          </label>
          <label className="settings-field">Remember YubiKey OTP slot
            <span className="segmented-control settings-slot" role="group" aria-label="Remembered YubiKey slot">
              <button type="button" className={draft.yubiKeySlot === '1' ? 'selected' : ''} onClick={() => setDraft((current) => ({ ...current, yubiKeySlot: '1' }))}>Slot 1</button>
              <button type="button" className={draft.yubiKeySlot === '2' ? 'selected' : ''} onClick={() => setDraft((current) => ({ ...current, yubiKeySlot: '2' }))}>Slot 2</button>
            </span>
          </label>
          <label className="quick-unlock-setting"><input type="checkbox" checked={draft.quickUnlockEnabled} onChange={(event) => setDraft((current) => ({ ...current, quickUnlockEnabled: event.target.checked }))} /><span><b>Enable quick unlock</b><small>Store the master password using Windows DPAPI. Quick unlock checks its last three characters and still requires the YubiKey. Other apps under your Windows account can access DPAPI-protected data.</small></span></label>
          {draft.quickUnlockEnabled && !preferences.quickUnlockAvailable && <p className="settings-note">Unlock a YubiKey-protected vault with the full master password to set up quick unlock.</p>}
          {error && <p className="form-error" role="alert">{error}</p>}
          <footer className="entry-dialog-actions"><button className="cancel-button" type="button" onClick={onClose} disabled={saving}>Cancel</button><button className="save-entry-button" type="submit" disabled={saving}>{saving ? <span className="spinner" /> : <Save size={16} />}{saving ? 'Saving' : 'Save settings'}</button></footer>
        </form>
      </section>
    </div>
  )
}

type CreateVaultRequest = {
  name: string
  password: string
  keyFile: File | null
  generateKeyFile: boolean
  useYubiKey: boolean
  slot: '1' | '2'
}

type VaultDialogResult =
  | { ok: true; name?: string; warning?: string }
  | { ok: false; cancelled?: boolean; error?: string }

function CreateVaultDialog({
  slot: initialSlot,
  waitingForYubiKeyTouch,
  onClose,
  onCreate,
}: {
  slot: '1' | '2'
  waitingForYubiKeyTouch: boolean
  onClose: () => void
  onCreate: (request: CreateVaultRequest) => Promise<VaultDialogResult>
}) {
  const [name, setName] = useState('My Vault')
  const [password, setPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [keyFileMode, setKeyFileMode] = useState<'none' | 'existing' | 'generate'>('none')
  const [keyFile, setKeyFile] = useState<File | null>(null)
  const [useYubiKey, setUseYubiKey] = useState(false)
  const [selectedSlot, setSelectedSlot] = useState<'1' | '2'>(initialSlot)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!password) {
      setError('A master password is required for a new database.')
      return
    }
    if (password !== confirmation) {
      setError('The master password confirmation does not match.')
      return
    }
    if (keyFileMode === 'existing' && !keyFile) {
      setError('Choose an existing key file or select Generate a new key file.')
      return
    }

    setBusy(true)
    setError('')
    const result = await onCreate({
      name,
      password,
      keyFile: keyFileMode === 'existing' ? keyFile : null,
      generateKeyFile: keyFileMode === 'generate',
      useYubiKey,
      slot: selectedSlot,
    })
    if (!result.ok && !result.cancelled) setError(result.error ?? 'Could not create the database.')
    setBusy(false)
  }

  return (
    <div className="entry-dialog-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) onClose() }}>
      <section className="entry-dialog" role="dialog" aria-modal="true" aria-labelledby="create-vault-title">
        <header className="entry-dialog-header"><div><p className="eyebrow">NEW DATABASE</p><h2 id="create-vault-title">Create a vault</h2></div><button className="icon-button" type="button" onClick={onClose} disabled={busy} aria-label="Close dialog" title="Close dialog"><X size={18} /></button></header>
        <form className="entry-form" onSubmit={(event) => void submit(event)}>
          <label className="dialog-field">Database name<input autoFocus value={name} onChange={(event) => setName(event.target.value)} required /></label>
          <label className="dialog-field">Master password<input type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} required /></label>
          <label className="dialog-field">Confirm master password<input type="password" autoComplete="new-password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} required /></label>
          <label className="dialog-field">Key file
            <select value={keyFileMode} onChange={(event) => setKeyFileMode(event.target.value as typeof keyFileMode)}>
              <option value="none">No key file</option><option value="existing">Use an existing key file</option><option value="generate">Generate and save a new key file</option>
            </select>
          </label>
          {keyFileMode === 'existing' &&           <label className="dialog-field">Choose key file<input type="file" accept=".key,.keyx,application/octet-stream" onChange={(event) => setKeyFile(event.target.files?.[0] ?? null)} /></label>}
          <label className="quick-unlock-setting"><input type="checkbox" checked={useYubiKey} onChange={(event) => setUseYubiKey(event.target.checked)} /><span><b>Require YubiKey challenge-response</b><small>Uses an already-configured OTP slot; Latch does not program the key. YubiKey Manager CLI must be installed.{useYubiKey && ' Touch the key when it flashes.'}</small></span></label>
          {useYubiKey && <label className="dialog-field">YubiKey OTP slot
            <span className="segmented-control settings-slot" role="group" aria-label="YubiKey OTP slot">
              <button type="button" className={selectedSlot === '1' ? 'selected' : ''} onClick={() => setSelectedSlot('1')}>Slot 1</button>
              <button type="button" className={selectedSlot === '2' ? 'selected' : ''} onClick={() => setSelectedSlot('2')}>Slot 2</button>
            </span>
          </label>}
          {error && <p className="form-error" role="alert">{error}</p>}
          <footer className="entry-dialog-actions"><button className="cancel-button" type="button" onClick={onClose} disabled={busy}>Cancel</button><button className="save-entry-button" type="submit" disabled={busy}>{busy ? <span className="spinner" /> : <Save size={16} />}{busy ? 'Creating database' : 'Create database'}</button></footer>
        </form>
      </section>
      {useYubiKey && waitingForYubiKeyTouch && <div className="yubikey-touch-overlay" role="status" aria-live="assertive" aria-atomic="true">
        <div className="yubikey-touch-card"><Fingerprint size={44} aria-hidden="true" /><b>Touch your YubiKey now</b><span>Touch the key when it flashes to continue.</span></div>
      </div>}
    </div>
  )
}

type CredentialChangeRequest = {
  currentPassword: string
  newPassword: string
  removePassword: boolean
  replacementKeyFile: File | null
  removeKeyFile: boolean
  useYubiKey: boolean
  slot: '1' | '2'
}

type CredentialChangeResult =
  | { ok: true; backupName: string; warning?: string }
  | { ok: false; error: string }

function VaultSecurityDialog({
  protection,
  keyFileName,
  onClose,
  onSave,
}: {
  protection: { hasMasterPassword: boolean; hasKeyFile: boolean; usesYubiKey: boolean; slot: '1' | '2' }
  keyFileName: string
  onClose: () => void
  onSave: (request: CredentialChangeRequest, onYubiKeyTouchStateChange: (waiting: boolean) => void) => Promise<CredentialChangeResult>
}) {
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [removePassword, setRemovePassword] = useState(false)
  const [replacementKeyFile, setReplacementKeyFile] = useState<File | null>(null)
  const [removeKeyFile, setRemoveKeyFile] = useState(false)
  const [useYubiKey, setUseYubiKey] = useState(protection.usesYubiKey)
  const [slot, setSlot] = useState<'1' | '2'>(protection.slot)
  const [busy, setBusy] = useState(false)
  const [waitingForYubiKeyTouch, setWaitingForYubiKeyTouch] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  async function generateKeyFile() {
    if (!window.vaultBridge) {
      setError('Key files can only be saved from the desktop app.')
      return
    }
    setBusy(true)
    setError('')
    try {
      const data = await KdbxCredentials.createRandomKeyFile()
      const result = await window.vaultBridge.saveKeyFile(data)
      if (!result.ok) {
        if (!result.cancelled) setError(result.error ?? 'Could not save the key file.')
        return
      }
      setReplacementKeyFile(new File([asArrayBuffer(data)], result.name, { type: 'application/octet-stream' }))
      setRemoveKeyFile(false)
    } catch (generationError) {
      setError(generationError instanceof Error ? generationError.message : 'Could not generate a key file.')
    } finally {
      setBusy(false)
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (protection.hasMasterPassword && !currentPassword) {
      setError('Enter the current master password to verify this change.')
      return
    }
    if (removePassword && newPassword) {
      setError('Clear the new password field or uncheck Remove master password.')
      return
    }
    if (!newPassword && confirmation) {
      setError('Enter a new master password before confirming it.')
      return
    }
    if (newPassword && newPassword !== confirmation) {
      setError('The new master password confirmation does not match.')
      return
    }
    if (removeKeyFile && replacementKeyFile) {
      setError('Choose a replacement key file or remove the current key file, not both.')
      return
    }
    const willHaveMasterPassword = !removePassword && Boolean(newPassword || protection.hasMasterPassword)
    const willHaveKeyFile = Boolean(replacementKeyFile || (protection.hasKeyFile && !removeKeyFile))
    if (!willHaveMasterPassword && !willHaveKeyFile && !useYubiKey) {
      setError('The database must keep at least one protection factor.')
      return
    }

    setBusy(true)
    setError('')
    const result = await onSave({
      currentPassword,
      newPassword,
      removePassword,
      replacementKeyFile,
      removeKeyFile,
      useYubiKey,
      slot,
    }, setWaitingForYubiKeyTouch)
    if (result.ok) {
      setSuccess(`Credentials updated. Backup created: ${result.backupName}${result.warning ? ` ${result.warning}` : ''}`)
      setCurrentPassword('')
      setNewPassword('')
      setConfirmation('')
    } else {
      setError(result.error)
    }
    setBusy(false)
  }

  return (
    <div className="entry-dialog-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) onClose() }}>
      <section className="entry-dialog" role="dialog" aria-modal="true" aria-labelledby="vault-security-title">
        <header className="entry-dialog-header"><div><p className="eyebrow">DATABASE SECURITY</p><h2 id="vault-security-title">Password and key factors</h2></div><button className="icon-button" type="button" onClick={onClose} disabled={busy} aria-label="Close dialog" title="Close dialog"><X size={18} /></button></header>
        {(useYubiKey || protection.usesYubiKey) && <div className="yubikey-touch-note"><Fingerprint size={17} aria-hidden="true" /><span><b>Touch your YubiKey when prompted</b><small>Touch the key when it flashes to continue. You may need to touch it more than once.</small></span></div>}
        <form className="entry-form" onSubmit={(event) => void submit(event)}>
          {protection.hasMasterPassword
            ? <label className="dialog-field">Current master password<input type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} required /></label>
            : <p className="settings-note">This database does not currently use a master password.</p>}
          <label className="dialog-field">New master password<input type="password" autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} disabled={removePassword} placeholder="Enter your new password" /></label>
          <label className="dialog-field">Confirm new master password<input type="password" autoComplete="new-password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} disabled={removePassword} required={Boolean(newPassword)} placeholder="Re-enter the new master password" /></label>
          {protection.hasMasterPassword && <label className="quick-unlock-setting"><input type="checkbox" checked={removePassword} onChange={(event) => { const checked = event.target.checked; setRemovePassword(checked); if (checked) { setNewPassword(''); setConfirmation('') } }} /><span><b>Remove master password</b><small>Requires another factor to remain enabled.</small></span></label>}
          <div className="credential-keyfile"><b>Key file</b><small>{protection.hasKeyFile && !removeKeyFile ? `Current key file: ${replacementKeyFile?.name ?? keyFileName}` : 'No key file will be used unless you select or generate one.'}</small>
            <label className="dialog-field">Add or replace with an existing key file<input type="file" accept=".key,.keyx,application/octet-stream" onChange={(event) => { setReplacementKeyFile(event.target.files?.[0] ?? null); setRemoveKeyFile(false) }} /></label>
            <button className="cancel-button" type="button" onClick={() => void generateKeyFile()} disabled={busy}><FileKey size={14} /> Generate and save a key file</button>
            {protection.hasKeyFile && <label className="quick-unlock-setting"><input type="checkbox" checked={removeKeyFile} onChange={(event) => { setRemoveKeyFile(event.target.checked); if (event.target.checked) setReplacementKeyFile(null) }} /><span><b>Remove current key file</b></span></label>}
          </div>
          <label className="quick-unlock-setting"><input type="checkbox" checked={useYubiKey} onChange={(event) => setUseYubiKey(event.target.checked)} /><span><b>Require YubiKey challenge-response</b><small>Uses an already-configured OTP slot. Latch will not reprogram the YubiKey.</small></span></label>
          {useYubiKey && <label className="dialog-field">YubiKey OTP slot
            <span className="segmented-control settings-slot" role="group" aria-label="YubiKey OTP slot">
              <button type="button" className={slot === '1' ? 'selected' : ''} onClick={() => setSlot('1')}>Slot 1</button>
              <button type="button" className={slot === '2' ? 'selected' : ''} onClick={() => setSlot('2')}>Slot 2</button>
            </span>
          </label>}
          <p className="settings-note">Saving first creates a timestamped backup beside the database. Keep key files separate from the vault file.</p>
          {error && <p className="form-error" role="alert">{error}</p>}
          {success && <p className="settings-note" role="status">{success}</p>}
          <footer className="entry-dialog-actions"><button className="cancel-button" type="button" onClick={onClose} disabled={busy}>{success ? 'Done' : 'Cancel'}</button>{!success && <button className="save-entry-button" type="submit" disabled={busy}>{busy ? <span className="spinner" /> : <Save size={16} />}{busy ? 'Updating credentials' : 'Save credential changes'}</button>}</footer>
        </form>
      </section>
      {waitingForYubiKeyTouch && <div className="yubikey-touch-overlay" role="status" aria-live="assertive" aria-atomic="true">
        <div className="yubikey-touch-card"><Fingerprint size={44} aria-hidden="true" /><b>Touch your YubiKey now</b><span>Touch the key when it flashes to continue. You may be asked more than once.</span></div>
      </div>}
    </div>
  )
}

function readField(entry: KdbxEntry, name: string) {
  const value = entry.fields.get(name)
  return value instanceof ProtectedValue ? value.getText() : value ?? ''
}

function toHex(bytes: Uint8Array) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function fromHex(hex: string) {
  return Uint8Array.from(hex.match(/.{2}/g) ?? [], (byte) => Number.parseInt(byte, 16))
}

function asArrayBuffer(bytes: Uint8Array) {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer
}

function createYubiKeyChallengeResponse(
  slot: '1' | '2',
  onUsed?: () => void,
  onYubiKeyTouchStateChange?: (waiting: boolean) => void,
) {
  return async (challenge: ArrayBuffer) => {
    const bridge = window.vaultBridge
    if (!bridge) throw new Error('Open the desktop app to use a YubiKey.')
    onYubiKeyTouchStateChange?.(true)
    try {
      const result = await bridge.yubiKeyChallenge(toHex(new Uint8Array(challenge)), slot)
      if (!result.ok) throw new Error(result.error)
      onUsed?.()
      return asArrayBuffer(fromHex(result.response))
    } finally {
      onYubiKeyTouchStateChange?.(false)
    }
  }
}

function createTotp(entry: KdbxEntry, otpAuth: typeof import('otpauth')) {
  const fields = new Map(
    Array.from(entry.fields.keys(), (name) => [name.toLowerCase(), readField(entry, name).trim()]),
  )

  for (const uri of [fields.get('otp'), fields.get('totp url'), fields.get('url')]) {
    if (!uri?.toLowerCase().startsWith('otpauth://')) continue
    try {
      const parsed = otpAuth.URI.parse(uri)
      if (parsed instanceof otpAuth.TOTP) return parsed
    } catch {
      continue
    }
  }

  const keeOtp = fields.get('otp')
  if (keeOtp?.includes('=')) {
    const settings = new URLSearchParams(keeOtp)
    const key = settings.get('key')
    if (key) {
      try {
        const rawAlgorithm = (settings.get('otpHashMode') || 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '')
        const algorithm = rawAlgorithm.includes('256') ? 'SHA256' : rawAlgorithm.includes('512') ? 'SHA512' : 'SHA1'
        const rawDigits = Number(settings.get('size'))
        const rawPeriod = Number(settings.get('step'))
        return new otpAuth.TOTP({
          secret: otpAuth.Secret.fromBase32(key.replace(/[\s=-]/g, '')),
          algorithm,
          digits: rawDigits === 8 ? 8 : 6,
          period: Number.isInteger(rawPeriod) && rawPeriod > 0 && rawPeriod <= 300 ? rawPeriod : 30,
        })
      } catch {
        return null
      }
    }
  }

  const seed = fields.get('totp seed') || fields.get('timeotp-secret-base32') || fields.get('otp seed')
  if (!seed) return null

  const settings = (fields.get('totp settings') || '').split(/[;,]/).map((value) => value.trim())
  const rawAlgorithm = fields.get('timeotp-algorithm')?.toUpperCase() || settings[2]?.toUpperCase() || 'SHA1'
  const algorithm = rawAlgorithm.includes('256') ? 'SHA256' : rawAlgorithm.includes('512') ? 'SHA512' : 'SHA1'
  const rawPeriod = Number(fields.get('timeotp-period') || settings[0])
  const rawDigits = Number(fields.get('timeotp-length') || settings[1])

  try {
    return new otpAuth.TOTP({
      secret: otpAuth.Secret.fromBase32(seed.replace(/[\s=-]/g, '')),
      algorithm,
      digits: rawDigits === 8 ? 8 : 6,
      period: Number.isInteger(rawPeriod) && rawPeriod > 0 && rawPeriod <= 300 ? rawPeriod : 30,
    })
  } catch {
    return null
  }
}

function unlockErrorMessage(error: unknown) {
  if (error instanceof KdbxError) {
    switch (error.code) {
      case Consts.ErrorCodes.InvalidKey:
        return 'The vault rejected these credentials. Verify the master password and the YubiKey slot configured for this database.'
      case Consts.ErrorCodes.BadSignature:
        return 'This file is not a valid KDBX database or its header is damaged.'
      case Consts.ErrorCodes.FileCorrupt:
        return 'The KDBX file appears to be damaged or incomplete.'
      case Consts.ErrorCodes.InvalidVersion:
        return 'This KDBX version is not supported.'
      case Consts.ErrorCodes.Unsupported:
      case Consts.ErrorCodes.NotImplemented:
        return 'This vault uses a KDF or feature that Latch does not support yet.'
      default:
        return 'Latch could not read this KDBX database.'
    }
  }

  if (error instanceof Error && /YubiKey|ykman|Argon2/i.test(error.message)) return error.message
  if (error instanceof Error && error.message) {
    return `Vault open failed (${error.name}): ${error.message.slice(0, 180)}`
  }
  return 'Latch could not open this vault. Check the KDBX file and its key settings.'
}

function App() {
  const [file, setFile] = useState<File | null>(null)
  const [keyFile, setKeyFile] = useState<File | null>(null)
  const [keyFileData, setKeyFileData] = useState<Uint8Array | null>(null)
  const [recentVaultName, setRecentVaultName] = useState('')
  const [database, setDatabase] = useState<Kdbx | null>(null)
  const [vaultProtection, setVaultProtection] = useState({ hasMasterPassword: true, hasKeyFile: false, usesYubiKey: false, slot: '1' as '1' | '2' })
  const [entries, setEntries] = useState<VaultEntry[]>([])
  const [vaultName, setVaultName] = useState('')
  const [masterPassword, setMasterPassword] = useState('')
  const [useYubiKey, setUseYubiKey] = useState(true)
  const [vaultNotice, setVaultNotice] = useState('')
  const [slot, setSlot] = useState<'1' | '2'>('1')
  const [preferences, setPreferences] = useState(defaultPreferences)
  const [quickUnlockAvailable, setQuickUnlockAvailable] = useState(false)
  const [quickUnlockMode, setQuickUnlockMode] = useState(false)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [createVaultOpen, setCreateVaultOpen] = useState(false)
  const [vaultSecurityOpen, setVaultSecurityOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [waitingForYubiKeyTouch, setWaitingForYubiKeyTouch] = useState(false)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')
  const [activeGroupId, setActiveGroupId] = useState(allEntriesGroupId)
  const [activeEntry, setActiveEntry] = useState<KdbxEntry | null>(null)
  const [showMasterPassword, setShowMasterPassword] = useState(false)
  const [showPassword, setShowPassword] = useState(false)
  const [copied, setCopied] = useState('')
  const [clock, setClock] = useState(0)
  const [entryDialogOpen, setEntryDialogOpen] = useState(false)
  const [newEntryDraft, setNewEntryDraft] = useState<NewEntryDraft>(createEmptyDraft)
  const [targetGroupId, setTargetGroupId] = useState('')
  const [entrySaveError, setEntrySaveError] = useState('')
  const [savingEntry, setSavingEntry] = useState(false)
  const [showNewPassword, setShowNewPassword] = useState(false)
  const [generatorOpen, setGeneratorOpen] = useState(false)
  const [generatorMode, setGeneratorMode] = useState<'password' | 'passphrase'>('password')
  const [passwordLength, setPasswordLength] = useState(24)
  const [passphraseWordCount, setPassphraseWordCount] = useState(12)
  const [characterOptions, setCharacterOptions] = useState({ lowercase: true, uppercase: true, numbers: true, symbols: true })
  const [generatedEntropyBits, setGeneratedEntropyBits] = useState<number | null>(null)
  const [generatedSecretKind, setGeneratedSecretKind] = useState<'password' | 'passphrase'>('password')
  const [totpState, setTotpState] = useState<{ entryId: string; value: OTPAuthTypes.TOTP | null }>({ entryId: '', value: null })
  const otpClipboardTimer = useRef<number | null>(null)
  const credentialClipboardTimer = useRef<number | null>(null)
  const copiedResetTimer = useRef<number | null>(null)
  const searchInputRef = useRef<HTMLInputElement | null>(null)
  const fileFromPickerRef = useRef(false)
  const keyFileDataRef = useRef<Uint8Array | null>(null)

  function updateKeyFileData(next: Uint8Array | null) {
    if (keyFileDataRef.current && keyFileDataRef.current !== next) {
      keyFileDataRef.current.fill(0)
    }
    keyFileDataRef.current = next
    setKeyFileData(next)
  }

  function resetSessionState(nextQuickUnlockMode: boolean) {
    setDatabase(null)
    setEntries([])
    setVaultName('')
    setActiveEntry(null)
    setTotpState({ entryId: '', value: null })
    setQuery('')
    setActiveGroupId(allEntriesGroupId)
    setShowMasterPassword(false)
    setShowPassword(false)
    setMasterPassword('')
    setEntryDialogOpen(false)
    setNewEntryDraft(createEmptyDraft())
    setEntrySaveError('')
    setShowNewPassword(false)
    setGeneratorOpen(false)
    setGeneratedEntropyBits(null)
    setVaultSecurityOpen(false)
    setVaultNotice('')
    setError('')
    setCopied('')
    updateKeyFileData(null)
    setQuickUnlockMode(nextQuickUnlockMode)
  }

  useEffect(() => {
    if (!database) return
    const timer = window.setInterval(() => setClock(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [database])

  useEffect(() => {
    let active = true
    const bridge = window.vaultBridge
    if (!bridge) return () => { active = false }
    void Promise.all([bridge.getSettings(), bridge.openLastVault()]).then(([savedPreferences, recentVault]) => {
      if (!active) return
      setPreferences(savedPreferences)
      setSlot(savedPreferences.yubiKeySlot)
      setUseYubiKey(true)
      setQuickUnlockAvailable(savedPreferences.quickUnlockAvailable)
      if (recentVault.ok) {
        const data = new Uint8Array(recentVault.data).buffer as ArrayBuffer
        fileFromPickerRef.current = false
        setFile(new File([data], recentVault.name, { type: 'application/octet-stream' }))
        setRecentVaultName(recentVault.name)
      }
    }).catch(() => {})
    return () => { active = false }
  }, [])

  useEffect(() => {
    if (!database) return
    let timeout = 0
    const lockForInactivity = () => {
      resetSessionState(quickUnlockAvailable)
    }
    const resetTimer = () => {
      window.clearTimeout(timeout)
      timeout = window.setTimeout(lockForInactivity, autoLockTimeoutMs)
    }
    const activityEvents: Array<keyof WindowEventMap> = ['pointerdown', 'keydown', 'wheel', 'touchstart']
    activityEvents.forEach((name) => window.addEventListener(name, resetTimer, { passive: true }))
    resetTimer()
    return () => {
      window.clearTimeout(timeout)
      activityEvents.forEach((name) => window.removeEventListener(name, resetTimer))
    }
  }, [database, quickUnlockAvailable])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k' && database) {
        event.preventDefault()
        searchInputRef.current?.focus()
        searchInputRef.current?.select()
      } else if (event.key === 'Escape' && !busy && !savingEntry) {
        if (entryDialogOpen) closeEntryDialog()
        else if (vaultSecurityOpen) setVaultSecurityOpen(false)
        else if (createVaultOpen) setCreateVaultOpen(false)
        else if (settingsOpen) setSettingsOpen(false)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [database, busy, savingEntry, entryDialogOpen, vaultSecurityOpen, createVaultOpen, settingsOpen])

  useEffect(() => () => {
    if (otpClipboardTimer.current !== null) window.clearTimeout(otpClipboardTimer.current)
    if (credentialClipboardTimer.current !== null) window.clearTimeout(credentialClipboardTimer.current)
    if (copiedResetTimer.current !== null) window.clearTimeout(copiedResetTimer.current)
    keyFileDataRef.current?.fill(0)
  }, [])

  const availableGroups = useMemo<KdbxGroup[]>(() => {
    if (!database) return []
    const recycleBinIds = getRecycleBinGroupIds(database)
    const rootGroup = database.getDefaultGroup()
    const groupsById = new Map<string, KdbxGroup>([[rootGroup.uuid.id, rootGroup]])
    for (const group of rootGroup.allGroups()) {
      if (!recycleBinIds.has(group.uuid.id)) groupsById.set(group.uuid.id, group)
    }
    return Array.from(groupsById.values())
  }, [database])

  const groupNavItems = useMemo(() => {
    const counts = new Map<string, { id: string; name: string; count: number }>()
    for (const entry of entries) {
      const parentId = entry.record.parentGroup?.uuid.id ?? 'unfiled'
      const existing = counts.get(parentId)
      if (existing) existing.count += 1
      else counts.set(parentId, { id: parentId, name: entry.groupName, count: 1 })
    }
    const sorted = Array.from(counts.values()).sort((a, b) => a.name.localeCompare(b.name))
    return [{ id: allEntriesGroupId, name: 'All entries', count: entries.length }, ...sorted]
  }, [entries])

  const activeGroupName = groupNavItems.find((item) => item.id === activeGroupId)?.name ?? 'All entries'

  const passwordAlphabet = Object.entries(characterOptions)
    .filter(([setName, enabled]) => enabled && setName in characterSets)
    .map(([setName]) => characterSets[setName as keyof typeof characterSets])
    .join('')
  const selectedCharacterSets = Object.entries(characterOptions)
    .filter(([, enabled]) => enabled)
    .map(([setName]) => setName)
  const estimatedEntropyBits = generatorMode === 'password'
    ? estimateEntropyBits(passwordLength, passwordAlphabet.length)
    : estimateEntropyBits(passphraseWordCount, passphraseWords.length)
  const entropyQuality = describeEntropyQuality(estimatedEntropyBits)

  const visibleEntries = useMemo(() => {
    const normalizedQuery = query.trim().toLocaleLowerCase()
    return entries.filter((entry) => {
      const entryGroupId = entry.record.parentGroup?.uuid.id ?? 'unfiled'
      const inGroup = activeGroupId === allEntriesGroupId || entryGroupId === activeGroupId
      const matchesQuery = [readField(entry.record, 'Title'), readField(entry.record, 'UserName'), readField(entry.record, 'URL'), entry.groupName]
        .some((value) => value.toLocaleLowerCase().includes(normalizedQuery))
      return inGroup && matchesQuery
    })
  }, [activeGroupId, entries, query])

  const selectedEntry = visibleEntries.find((entry) => entry.record.uuid.id === activeEntry?.uuid.id)?.record ?? visibleEntries[0]?.record ?? null
  useEffect(() => {
    if (!selectedEntry) return
    let active = true
    void import('otpauth').then((otpAuth) => {
      if (active) setTotpState({ entryId: selectedEntry.uuid.id, value: createTotp(selectedEntry, otpAuth) })
    })
    return () => { active = false }
  }, [selectedEntry])
  const totp = totpState.entryId === selectedEntry?.uuid.id ? totpState.value : null
  const totpCode = totp?.generate({ timestamp: clock }) ?? ''
  const totpRemaining = totp ? totp.period - Math.floor(clock / 1000) % totp.period : 0

  async function reopenLastVault() {
    if (!window.vaultBridge) return
    const result = await window.vaultBridge.openLastVault()
    if (!result.ok) {
      setError(result.error)
      setRecentVaultName('')
      return
    }
    const data = new Uint8Array(result.data).buffer as ArrayBuffer
    fileFromPickerRef.current = false
    setFile(new File([data], result.name, { type: 'application/octet-stream' }))
    setKeyFile(null)
    updateKeyFileData(null)
    setQuickUnlockMode(false)
    setError('')
  }

  async function unlockVault(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!file || (!masterPassword && !keyFile && !useYubiKey)) return

    setBusy(true)
    setError('')
    try {
      const currentKeyFile = keyFile ? new Uint8Array(await keyFile.arrayBuffer()) : null
      let passwordToUse = masterPassword
      if (quickUnlockMode) {
        if (!window.vaultBridge) throw new Error('Quick unlock is only available in the desktop app.')
        const verification = await window.vaultBridge.verifyQuickUnlock(masterPassword)
        if (!verification.ok) throw new Error(verification.error)
        passwordToUse = verification.password
      }

      let yubikeyWasUsed = false
      const challengeResponse = useYubiKey || quickUnlockMode
        ? createYubiKeyChallengeResponse(slot, () => { yubikeyWasUsed = true }, setWaitingForYubiKeyTouch)
        : undefined
      const credentials = new KdbxCredentials(
        passwordToUse ? ProtectedValue.fromString(passwordToUse) : null,
        currentKeyFile,
        challengeResponse,
      )
      const opened = await Kdbx.load(await file.arrayBuffer(), credentials)
      if (quickUnlockMode && !yubikeyWasUsed) {
        throw new Error('Quick unlock requires a database protected with YubiKey challenge-response.')
      }
      setClock(Date.now())
      if (window.vaultBridge) {
        if (fileFromPickerRef.current) {
          const remembered = await window.vaultBridge.rememberLastVault(file)
          if (!remembered.ok) {
            throw new Error(remembered.error)
          }
          fileFromPickerRef.current = false
          setRecentVaultName(remembered.name)
        }
        try {
          if (!quickUnlockMode && preferences.quickUnlockEnabled && yubikeyWasUsed) {
            const stored = await window.vaultBridge.storeQuickUnlockPassword(passwordToUse)
            setQuickUnlockAvailable(stored.ok)
          } else if (!quickUnlockMode && preferences.quickUnlockEnabled) {
            await window.vaultBridge.clearQuickUnlock()
            setQuickUnlockAvailable(false)
          }
        } catch {
          if (!quickUnlockMode && preferences.quickUnlockEnabled) setQuickUnlockAvailable(false)
        }
      }
      setDatabase(opened)
      setEntries(listEntries(opened))
      setVaultName(file.name)
      updateKeyFileData(currentKeyFile)
      setVaultProtection({
        hasMasterPassword: Boolean(passwordToUse),
        hasKeyFile: Boolean(currentKeyFile),
        usesYubiKey: yubikeyWasUsed,
        slot,
      })
      setUseYubiKey(yubikeyWasUsed)
      setMasterPassword('')
      setQuickUnlockMode(false)
      setShowMasterPassword(false)
      setVaultNotice('')
      setQuery('')
      setActiveGroupId(allEntriesGroupId)
      setActiveEntry(null)
      setTotpState({ entryId: '', value: null })
      setShowPassword(false)
    } catch (unlockError) {
      setError(unlockErrorMessage(unlockError))
    } finally {
      setBusy(false)
    }
  }

  async function createVault(request: CreateVaultRequest): Promise<VaultDialogResult> {
    if (!window.vaultBridge) return { ok: false, error: 'Databases can only be created in the desktop app.' }
    setBusy(true)
    setError('')
    try {
      let nextKeyFile = request.keyFile
      let nextKeyFileData = request.keyFile ? new Uint8Array(await request.keyFile.arrayBuffer()) : null
      if (request.generateKeyFile) {
        const generatedKeyFile = await KdbxCredentials.createRandomKeyFile()
        const result = await window.vaultBridge.saveKeyFile(generatedKeyFile)
        if (!result.ok) {
          return result.cancelled ? { ok: false, cancelled: true } : { ok: false, error: result.error ?? 'Could not save the key file.' }
        }
        nextKeyFileData = new Uint8Array(generatedKeyFile)
        nextKeyFile = new File([asArrayBuffer(nextKeyFileData)], result.name, { type: 'application/octet-stream' })
      }

      const credentials = new KdbxCredentials(
        ProtectedValue.fromString(request.password),
        nextKeyFileData,
        request.useYubiKey
          ? createYubiKeyChallengeResponse(request.slot, undefined, setWaitingForYubiKeyTouch)
          : undefined,
      )
      const created = Kdbx.create(credentials, request.name.trim())
      created.setKdf(Consts.KdfId.Argon2id)
      created.createDefaultGroup()
      created.createRecycleBin()
      const serialized = new Uint8Array(await created.save())
      const result = await window.vaultBridge.createVault(request.name.trim(), serialized, request.slot)
      if (!result.ok) {
        return result.cancelled ? { ok: false, cancelled: true } : { ok: false, error: result.error ?? 'Could not create the database.' }
      }

      const savedFile = new File([asArrayBuffer(serialized)], result.name, { type: 'application/octet-stream' })
      fileFromPickerRef.current = false
      setDatabase(created)
      setEntries(listEntries(created))
      setFile(savedFile)
      setKeyFile(nextKeyFile)
      updateKeyFileData(nextKeyFileData)
      setRecentVaultName(result.name)
      setVaultName(result.name)
      setMasterPassword('')
      setShowMasterPassword(false)
      setUseYubiKey(request.useYubiKey)
      setVaultProtection({
        hasMasterPassword: true,
        hasKeyFile: Boolean(nextKeyFileData),
        usesYubiKey: request.useYubiKey,
        slot: request.slot,
      })
      setSlot(request.slot)
      setPreferences((current) => ({ ...current, quickUnlockEnabled: false, quickUnlockAvailable: false, yubiKeySlot: request.slot }))
      setQuickUnlockAvailable(false)
      setQuickUnlockMode(false)
      setCreateVaultOpen(false)
      setVaultNotice(result.warning ?? '')
      setTotpState({ entryId: '', value: null })
      setQuery('')
      setActiveGroupId(allEntriesGroupId)
      setActiveEntry(null)
      return result
    } catch (createError) {
      return { ok: false, error: unlockErrorMessage(createError) }
    } finally {
      setBusy(false)
    }
  }

  async function changeVaultCredentials(
    request: CredentialChangeRequest,
    onYubiKeyTouchStateChange: (waiting: boolean) => void,
  ): Promise<CredentialChangeResult> {
    if (!database || !file || !window.vaultBridge) {
      return { ok: false, error: 'Open this vault in the desktop app before changing its credentials.' }
    }
    setBusy(true)
    try {
      const freshness = await window.vaultBridge.checkCurrentVault()
      if (!freshness.ok) return freshness

      const currentCredentials = new KdbxCredentials(
        vaultProtection.hasMasterPassword ? ProtectedValue.fromString(request.currentPassword) : null,
        keyFileData,
        vaultProtection.usesYubiKey
          ? createYubiKeyChallengeResponse(vaultProtection.slot, undefined, onYubiKeyTouchStateChange)
          : undefined,
      )
      const verified = await Kdbx.load(await file.arrayBuffer(), currentCredentials)
      const nextKeyFileData = request.replacementKeyFile
        ? new Uint8Array(await request.replacementKeyFile.arrayBuffer())
        : request.removeKeyFile
          ? null
          : keyFileData
      const nextPassword = request.removePassword
        ? null
        : request.newPassword || (vaultProtection.hasMasterPassword ? request.currentPassword : null)
      const hasAnyFactor = Boolean(nextPassword || nextKeyFileData || request.useYubiKey)
      if (!hasAnyFactor) {
        return { ok: false, error: 'Keep at least one protection factor: a master password, key file, or YubiKey.' }
      }

      verified.credentials = new KdbxCredentials(
        nextPassword ? ProtectedValue.fromString(nextPassword) : null,
        nextKeyFileData,
        request.useYubiKey
          ? createYubiKeyChallengeResponse(request.slot, undefined, onYubiKeyTouchStateChange)
          : undefined,
      )
      const serialized = new Uint8Array(await verified.save())
      const result = await window.vaultBridge.saveVaultCredentials(serialized, request.slot)
      if (!result.ok) return result

      setDatabase(verified)
      setEntries(listEntries(verified))
      fileFromPickerRef.current = false
      setFile(new File([asArrayBuffer(serialized)], file.name, { type: 'application/octet-stream' }))
      updateKeyFileData(nextKeyFileData)
      setKeyFile(request.replacementKeyFile ?? (request.removeKeyFile ? null : keyFile))
      setVaultProtection({
        hasMasterPassword: Boolean(nextPassword),
        hasKeyFile: Boolean(nextKeyFileData),
        usesYubiKey: request.useYubiKey,
        slot: request.slot,
      })
      setUseYubiKey(request.useYubiKey)
      setSlot(request.slot)
      setQuickUnlockAvailable(false)
      setQuickUnlockMode(false)
      setPreferences((current) => ({ ...current, quickUnlockEnabled: false, quickUnlockAvailable: false, yubiKeySlot: request.slot }))
      setVaultNotice(`Credentials updated. Backup created: ${result.backupName}`)
      return {
        ok: true,
        backupName: result.backupName,
        warning: result.warning ?? 'Quick unlock was disabled for safety. Re-enable it in Settings after the next full-password unlock.',
      }
    } catch (changeError) {
      return { ok: false, error: unlockErrorMessage(changeError) }
    } finally {
      setBusy(false)
    }
  }

  async function copyValue(label: string, value: string) {
    if (!value) return
    const clearAfterSeconds = label === 'otp'
      ? preferences.totpClipboardSeconds
      : label === 'username' || label === 'password'
        ? preferences.credentialClipboardSeconds
        : 0

    try {
      if (window.vaultBridge) {
        const result = await window.vaultBridge.copyToClipboard(value, clearAfterSeconds)
        if (!result.ok) return
      } else {
        await navigator.clipboard.writeText(value)
        const clipboardTimer = label === 'otp' ? otpClipboardTimer : credentialClipboardTimer
        if (clearAfterSeconds > 0) {
          if (clipboardTimer.current !== null) window.clearTimeout(clipboardTimer.current)
          clipboardTimer.current = window.setTimeout(async () => {
            try {
              if (await navigator.clipboard.readText() === value) await navigator.clipboard.writeText('')
            } catch {
              return
            }
          }, clearAfterSeconds * 1000)
        }
      }
      setCopied(label)
      if (copiedResetTimer.current !== null) window.clearTimeout(copiedResetTimer.current)
      copiedResetTimer.current = window.setTimeout(() => {
        setCopied('')
        copiedResetTimer.current = null
      }, 1400)
    } catch {
      setCopied('')
    }
  }

  async function savePreferences(nextPreferences: AppPreferences) {
    if (!window.vaultBridge) return 'Settings can only be saved in the desktop app.'
    const { quickUnlockAvailable: _available, ...settingsToSave } = nextPreferences
    const result = await window.vaultBridge.saveSettings(settingsToSave)
    if (!result.ok) return result.error
    setPreferences(result.preferences)
    setSlot(result.preferences.yubiKeySlot)
    setQuickUnlockAvailable(result.preferences.quickUnlockAvailable)
    if (!result.preferences.quickUnlockEnabled) setQuickUnlockMode(false)
    return null
  }

  async function selectYubiKeySlot(nextSlot: '1' | '2') {
    setSlot(nextSlot)
    const nextPreferences = { ...preferences, yubiKeySlot: nextSlot }
    setPreferences(nextPreferences)
    if (window.vaultBridge) {
      const result = await window.vaultBridge.saveSettings({
        totpClipboardSeconds: nextPreferences.totpClipboardSeconds,
        credentialClipboardSeconds: nextPreferences.credentialClipboardSeconds,
        quickUnlockEnabled: nextPreferences.quickUnlockEnabled,
        yubiKeySlot: nextSlot,
      })
      if (result.ok) setPreferences(result.preferences)
    }
  }

  function openEntryDialog() {
    if (!database) return
    const rootGroup = database.getDefaultGroup()
    const targetGroup = activeGroupId === allEntriesGroupId
      ? rootGroup
      : availableGroups.find((group) => group.uuid.id === activeGroupId) ?? rootGroup
    setTargetGroupId(targetGroup.uuid.id)
    setNewEntryDraft(createEmptyDraft())
    setEntrySaveError('')
    setShowNewPassword(false)
    setGeneratorOpen(false)
    setGeneratedEntropyBits(null)
    setEntryDialogOpen(true)
  }

  function closeEntryDialog() {
    setEntryDialogOpen(false)
    setNewEntryDraft(createEmptyDraft())
    setShowNewPassword(false)
    setGeneratorOpen(false)
    setGeneratedEntropyBits(null)
  }

  function generateDraftSecret() {
    if (generatorMode === 'password' && !passwordAlphabet) {
      setEntrySaveError('Select at least one character set.')
      return
    }
    const secret = generatorMode === 'password'
      ? generateSecurePassword(passwordLength, passwordAlphabet)
      : generatePassphrase(passphraseWordCount)
    setNewEntryDraft((draft) => ({ ...draft, password: secret }))
    setShowNewPassword(true)
    setGeneratedSecretKind(generatorMode)
    setGeneratedEntropyBits(estimatedEntropyBits)
    setEntrySaveError('')
  }

  async function saveNewEntry(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!database || !newEntryDraft.title.trim()) return
    if (!window.vaultBridge) {
      setEntrySaveError('Open this vault in the desktop app to save changes.')
      return
    }

    setSavingEntry(true)
    setEntrySaveError('')
    let createdEntry: KdbxEntry | null = null
    try {
      const targetGroup = availableGroups.find((group) => group.uuid.id === targetGroupId) ?? database.getDefaultGroup()
      createdEntry = database.createEntry(targetGroup)
      createdEntry.fields.set('Title', newEntryDraft.title.trim())
      createdEntry.fields.set('UserName', newEntryDraft.username.trim())
      if (newEntryDraft.password) createdEntry.fields.set('Password', ProtectedValue.fromString(newEntryDraft.password))
      const totpValue = newEntryDraft.totp.trim()
      if (totpValue) {
        const otpAuth = await import('otpauth')
        if (totpValue.toLowerCase().startsWith('otpauth://')) {
          const parsed = otpAuth.URI.parse(totpValue)
          if (!(parsed instanceof otpAuth.TOTP)) throw new Error('Enter a valid TOTP URI.')
          createdEntry.fields.set('otp', ProtectedValue.fromString(totpValue))
        } else {
          const seed = totpValue.replace(/[\s=-]/g, '').toUpperCase()
          try {
            otpAuth.Secret.fromBase32(seed)
          } catch {
            throw new Error('Enter a valid Base32 TOTP secret or otpauth:// URI.')
          }
          createdEntry.fields.set('TOTP Seed', ProtectedValue.fromString(seed))
          createdEntry.fields.set('TOTP Settings', '30;6')
        }
      }
      if (newEntryDraft.url.trim()) createdEntry.fields.set('URL', newEntryDraft.url.trim())
      if (newEntryDraft.notes.trim()) createdEntry.fields.set('Notes', newEntryDraft.notes.trim())
      createdEntry.times.update()

      const serializedVault = await database.save()
      const result = await window.vaultBridge.saveLastVault(new Uint8Array(serializedVault))
      if (!result.ok) throw new Error(result.error)

      fileFromPickerRef.current = false
      setFile(new File([asArrayBuffer(new Uint8Array(serializedVault))], file?.name ?? vaultName, { type: 'application/octet-stream' }))
      setEntries(listEntries(database))
      setActiveEntry(createdEntry)
      setQuery('')
      setActiveGroupId(allEntriesGroupId)
      closeEntryDialog()
    } catch (saveError) {
      if (createdEntry) database.move(createdEntry, null)
      setEntrySaveError(saveError instanceof Error ? saveError.message : 'Could not save this entry.')
    } finally {
      setSavingEntry(false)
    }
  }

  function lockVault() {
    resetSessionState(false)
  }

  if (!database) {
    return (
      <main className="unlock-page">
        <header className="topbar">
          <a className="brand" href="#home" aria-label="Latch home">
            <span className="brand-mark"><LockKeyhole size={17} strokeWidth={2.2} /></span>
            <span>latch<span className="brand-period">.</span></span>
          </a>
          <div className="unlock-actions"><div className="local-badge"><span /> LOCAL VAULT</div><button className="icon-button" type="button" onClick={() => setSettingsOpen(true)} aria-label="Settings" title="Settings"><Settings2 size={17} /></button></div>
        </header>
        <section className="unlock-layout">
          <div className="intro-panel">
            <div className="eyebrow"><ShieldCheck size={15} /> PERSONAL CREDENTIALS</div>
            <h1>Your keys.<br /><em>Your control.</em></h1>
            <p className="intro-copy">Open a KeePass vault with the password you know and the YubiKey you hold.</p>
            <div className="assurance-list">
              <div><span className="assurance-icon"><FileKey size={16} /></span><span><b>Native KDBX</b><small>Your existing vault stays yours</small></span></div>
              <div><span className="assurance-icon"><Fingerprint size={16} /></span><span><b>Hardware-backed</b><small>Challenge-response via YubiKey</small></span></div>
              <div><span className="assurance-icon"><LockKeyhole size={16} /></span><span><b>Offline by design</b><small>No account, sync, or cloud copy</small></span></div>
            </div>
            <div className="intro-foot"><span className="foot-rule" /> KDBX 3 &amp; 4 COMPATIBLE</div>
          </div>
          <div className="unlock-panel">
            <div className="panel-heading">
              <div className="panel-icon"><KeyRound size={20} /></div>
              <div><p className="eyebrow">OPEN A VAULT</p><h2>Unlock your database</h2></div>
            </div>
            <form onSubmit={unlockVault}>
              <label className="field-label" htmlFor="vault-file">KeePass database</label>
              <label className={`file-picker ${file ? 'file-selected' : ''}`} htmlFor="vault-file">
                <span className="file-icon"><FileKey size={18} /></span>
                <span className="file-copy"><b>{file?.name ?? 'Choose a .kdbx file'}</b><small>{file ? `${(file.size / 1024).toFixed(0)} KB · ready to open` : 'Browse this device'}</small></span>
                <span className="browse-action">Browse</span>
                <input id="vault-file" type="file" accept=".kdbx,application/octet-stream" onChange={(event) => { fileFromPickerRef.current = Boolean(event.target.files?.[0]); setFile(event.target.files?.[0] ?? null); setKeyFile(null); updateKeyFileData(null); setQuickUnlockMode(false); setError('') }} />
              </label>
              <label className="key-file-picker"><span>Key file <small>(optional)</small></span><input type="file" onChange={(event) => { setKeyFile(event.target.files?.[0] ?? null); setError('') }} /></label>
              {recentVaultName && !file && <button className="recent-vault-button" type="button" onClick={() => void reopenLastVault()}><History size={15} /><span>Open recent <b>{recentVaultName}</b></span><ArrowUpRight size={14} /></button>}
              {quickUnlockMode && <button className="quick-unlock-toggle" type="button" onClick={() => { setQuickUnlockMode(false); setMasterPassword(''); setShowMasterPassword(false); setError('') }}>Use full master password</button>}
              <label className="field-label" htmlFor="master-password">{quickUnlockMode ? 'Last 3 characters of master password' : 'Master password'}</label>
              <div className="password-input-wrap"><input id="master-password" type={showMasterPassword ? 'text' : 'password'} autoComplete={quickUnlockMode ? 'off' : 'current-password'} value={masterPassword} onChange={(event) => setMasterPassword(event.target.value)} placeholder={quickUnlockMode ? 'Enter the final 3 characters' : 'Enter your master password'} required={quickUnlockMode || (!keyFile && !useYubiKey)} /><button type="button" className="reveal-button" onClick={() => setShowMasterPassword((visible) => !visible)} aria-label={showMasterPassword ? 'Hide master password' : 'Show master password'} title={showMasterPassword ? 'Hide master password' : 'Show master password'}>{showMasterPassword ? <EyeOff size={16} /> : <Eye size={16} />}</button></div>
              <div className="hardware-row">
                <div className="hardware-copy"><span className="yubi-icon"><Fingerprint size={17} /></span><span><b>YubiKey challenge-response</b><small>Use the key configured for this vault</small></span></div>
                <label className="switch" aria-label="Use YubiKey challenge-response"><input type="checkbox" checked={useYubiKey || quickUnlockMode} disabled={quickUnlockMode} onChange={(event) => setUseYubiKey(event.target.checked)} /><span className="switch-track" /></label>
              </div>
              {(useYubiKey || quickUnlockMode) && <div className="slot-row"><span>OTP slot</span><div className="segmented-control" role="group" aria-label="YubiKey OTP slot">
                <button type="button" className={slot === '1' ? 'selected' : ''} onClick={() => void selectYubiKeySlot('1')}>1 · Short press</button>
                <button type="button" className={slot === '2' ? 'selected' : ''} onClick={() => void selectYubiKeySlot('2')}>2 · Long press</button>
              </div></div>}
              {(useYubiKey || quickUnlockMode) && !waitingForYubiKeyTouch && <div className="yubikey-operation-note">
                <Fingerprint size={17} aria-hidden="true" />
                <span><b>Touch your YubiKey when prompted</b><small>It may flash during unlock; touch it to continue.</small></span>
              </div>}
              {quickUnlockMode && <p className="quick-unlock-note">YubiKey challenge-response is still required.</p>}
              {error && <p className="form-error" role="alert">{error}</p>}
              <button className="unlock-button" type="submit" disabled={!file || (!masterPassword && !keyFile && !useYubiKey) || busy}>
                {busy ? <span className="spinner" /> : <LockKeyhole size={17} />}
                {busy ? 'Unlocking vault' : 'Unlock vault'}
                {!busy && <ArrowUpRight size={16} />}
              </button>
            </form>
            <button className="create-vault-button" type="button" onClick={() => setCreateVaultOpen(true)}>Create a new database</button>
            <div className="panel-foot"><ShieldCheck size={14} /> Vault contents are processed on this device only</div>
          </div>
        </section>
        <footer className="page-footer"><span>Latch · Local password vault</span><span>NO TELEMETRY <i /> NO CLOUD</span></footer>
        {settingsOpen && <SettingsDialog preferences={preferences} onClose={() => setSettingsOpen(false)} onSave={savePreferences} />}
        {createVaultOpen && <CreateVaultDialog slot={slot} waitingForYubiKeyTouch={waitingForYubiKeyTouch} onClose={() => setCreateVaultOpen(false)} onCreate={createVault} />}
        {waitingForYubiKeyTouch && (useYubiKey || quickUnlockMode) && <div className="yubikey-touch-overlay" role="status" aria-live="assertive" aria-atomic="true">
          <div className="yubikey-touch-card"><Fingerprint size={44} aria-hidden="true" /><b>Touch your YubiKey now</b><span>Touch the key when it flashes to continue.</span></div>
        </div>}
      </main>
    )
  }

  return (
    <main className="vault-app">
      <aside className="vault-sidebar">
        <a className="brand" href="#home"><span className="brand-mark"><LockKeyhole size={17} strokeWidth={2.2} /></span><span>latch<span className="brand-period">.</span></span></a>
        <div className="vault-file"><span className="vault-file-icon"><FileKey size={16} /></span><span><b>{vaultName}</b><small>Unlocked locally</small></span><span className="status-dot" /></div>
        <div className="nav-caption">YOUR VAULT</div>
        <nav className="group-nav" aria-label="Vault groups">
          {groupNavItems.map((group) => {
            const Icon = group.id === allEntriesGroupId ? KeyRound : Folder
            return <button key={group.id} className={activeGroupId === group.id ? 'active' : ''} onClick={() => setActiveGroupId(group.id)}><Icon size={16} /><span>{group.name}</span><small>{group.count}</small></button>
          })}
        </nav>
        <div className="sidebar-bottom">
          <div className="encryption-note"><ShieldCheck size={15} /><span>Encrypted at rest<br /><b>Protected by your key</b></span></div>
          <button className="lock-action" onClick={() => setVaultSecurityOpen(true)}><KeyRound size={15} /> Password and key factors</button>
          <button className="lock-action" onClick={lockVault}><LogOut size={15} /> Lock vault</button>
        </div>
      </aside>
      <section className="entries-column">
        <div className="entries-header"><div><p className="eyebrow">DATABASE</p><h1>{activeGroupName}</h1></div><div className="entry-actions"><span className="entry-count">{visibleEntries.length} {visibleEntries.length === 1 ? 'item' : 'items'}</span><button className="add-entry-button" type="button" onClick={openEntryDialog} aria-label="Add entry" title="Add entry"><Plus size={18} /></button></div></div>
        <label className="search-box"><Search size={16} /><input ref={searchInputRef} value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search vault" /><kbd>Ctrl K</kbd></label>
        <div className="entry-list">
          {visibleEntries.map((entry) => {
            const title = readField(entry.record, 'Title') || 'Untitled entry'
            const username = readField(entry.record, 'UserName')
            return <button key={entry.record.uuid.id} className={`entry-row ${selectedEntry?.uuid.id === entry.record.uuid.id ? 'selected' : ''}`} onClick={() => { setActiveEntry(entry.record); setShowPassword(false) }}>
              <span className="entry-avatar">{title.trim().charAt(0).toUpperCase()}</span><span className="entry-summary"><b>{title}</b><small>{username || entry.groupName}</small></span><ArrowUpRight size={14} className="entry-arrow" />
            </button>
          })}
          {visibleEntries.length === 0 && <div className="empty-list"><Search size={20} /><b>No matching entries</b><span>Try another search or group.</span></div>}
        </div>
      </section>
      <section className="detail-column">
        {selectedEntry ? <>
          <header className="detail-topbar"><span className="secure-label"><span /> SECURE SESSION</span>{vaultNotice && <span className="vault-notice" role="status">{vaultNotice}</span>}<div className="detail-toolbar"><button className="icon-button" onClick={() => setVaultSecurityOpen(true)} aria-label="Password and key factors" title="Password and key factors"><KeyRound size={17} /></button><button className="icon-button" onClick={() => setSettingsOpen(true)} aria-label="Settings" title="Settings"><Settings2 size={17} /></button><button className="icon-button" onClick={lockVault} aria-label="Lock vault" title="Lock vault"><LogOut size={17} /></button></div></header>
          <div className="detail-content">
            <div className="detail-mark"><KeyRound size={24} /></div><p className="eyebrow">{selectedEntry.parentGroup?.name || 'UNFILED'}</p><h2>{readField(selectedEntry, 'Title') || 'Untitled entry'}</h2>
            <div className="detail-divider" />
            <div className="detail-field"><div className="detail-label">USERNAME <button onClick={() => void copyValue('username', readField(selectedEntry, 'UserName'))} aria-label="Copy username" title="Copy username">{copied === 'username' ? <Check size={15} /> : <Copy size={15} />}</button></div><p>{readField(selectedEntry, 'UserName') || <span className="muted-value">Not set</span>}</p></div>
            <div className="detail-field"><div className="detail-label">PASSWORD <button onClick={() => setShowPassword((value) => !value)} aria-label={showPassword ? 'Hide password' : 'Show password'} title={showPassword ? 'Hide password' : 'Show password'}>{showPassword ? <EyeOff size={15} /> : <Eye size={15} />}</button><button onClick={() => void copyValue('password', readField(selectedEntry, 'Password'))} aria-label="Copy password" title="Copy password">{copied === 'password' ? <Check size={15} /> : <Copy size={15} />}</button></div><p className={`secret-value ${showPassword ? 'revealed' : ''}`}>{showPassword ? readField(selectedEntry, 'Password') : readField(selectedEntry, 'Password') ? '••••••••••••' : <span className="muted-value">Not set</span>}</p></div>
            {totp && <div className="detail-field totp-field"><div className="detail-label">ONE-TIME CODE <button onClick={() => void copyValue('otp', totpCode)} aria-label="Copy one-time code" title="Copy one-time code">{copied === 'otp' ? <Check size={15} /> : <Copy size={15} />}</button></div><div className="totp-row"><p className="totp-code">{totpCode}</p><span className="totp-timer" aria-label={`${totpRemaining} seconds remaining`}>{totpRemaining}s</span></div><div className="totp-progress"><span style={{ transform: `scaleX(${totpRemaining / totp.period})` }} /></div></div>}
            <div className="detail-field"><div className="detail-label">WEBSITE</div><p className="url-value">{readField(selectedEntry, 'URL') || <span className="muted-value">Not set</span>}</p></div>
            {readField(selectedEntry, 'Notes') && <div className="detail-field notes-field"><div className="detail-label">NOTES</div><p>{readField(selectedEntry, 'Notes')}</p></div>}
            <div className="entry-meta"><span><Folder size={14} /> {selectedEntry.parentGroup?.name || 'Unfiled'}</span><span>Opened from KDBX</span></div>
          </div>
          <footer className="detail-footer"><ShieldCheck size={14} /> Secrets stay in this session <span>{copied ? 'Copied to clipboard' : ''}</span></footer>
        </> : <div className="empty-detail"><div className="detail-mark"><KeyRound size={24} /></div><h2>Select an entry</h2><p>Choose an item from your vault to view its details.</p></div>}
      </section>
      {vaultSecurityOpen && <VaultSecurityDialog
        protection={{ ...vaultProtection, hasKeyFile: Boolean(keyFileData) }}
        keyFileName={keyFile?.name ?? ''}
        onClose={() => setVaultSecurityOpen(false)}
        onSave={changeVaultCredentials}
      />}
      {entryDialogOpen && <div className="entry-dialog-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) closeEntryDialog() }}>
        <section className="entry-dialog" role="dialog" aria-modal="true" aria-labelledby="entry-dialog-title">
          <header className="entry-dialog-header"><div><p className="eyebrow">DATABASE ENTRY</p><h2 id="entry-dialog-title">Add entry</h2></div><button className="icon-button" type="button" onClick={closeEntryDialog} aria-label="Close dialog" title="Close dialog"><X size={18} /></button></header>
          <form className="entry-form" onSubmit={saveNewEntry}>
            <div className="entry-form-grid">
              <label className="dialog-field">Title<input autoFocus value={newEntryDraft.title} onChange={(event) => setNewEntryDraft((draft) => ({ ...draft, title: event.target.value }))} required /></label>
              <label className="dialog-field">Group<select value={targetGroupId} onChange={(event) => setTargetGroupId(event.target.value)}>{availableGroups.map((group) => <option key={group.uuid.id} value={group.uuid.id}>{group.name || 'Root'}</option>)}</select></label>
            </div>
            <label className="dialog-field">Username<input autoComplete="off" value={newEntryDraft.username} onChange={(event) => setNewEntryDraft((draft) => ({ ...draft, username: event.target.value }))} /></label>
            <label className="dialog-field" htmlFor="new-entry-password">Password</label>
            <div className="new-password-wrap"><input id="new-entry-password" type={showNewPassword ? 'text' : 'password'} autoComplete="new-password" value={newEntryDraft.password} onChange={(event) => { setNewEntryDraft((draft) => ({ ...draft, password: event.target.value })); setGeneratedEntropyBits(null) }} /><button className="icon-button" type="button" onClick={() => setShowNewPassword((visible) => !visible)} aria-label={showNewPassword ? 'Hide new password' : 'Show new password'} title={showNewPassword ? 'Hide password' : 'Show password'}>{showNewPassword ? <EyeOff size={17} /> : <Eye size={17} />}</button><button className={`icon-button generator-toggle ${generatorOpen ? 'active' : ''}`} type="button" onClick={() => setGeneratorOpen((open) => !open)} aria-label="Password generator" title="Password generator"><RefreshCw size={17} /></button></div>
            {generatedEntropyBits !== null && <div className="entropy-summary"><span><b>{describeEntropyQuality(generatedEntropyBits)} quality</b><small>{generatedSecretKind === 'password' ? `${passwordLength} characters · ${selectedCharacterSets.join(', ')} (${passwordAlphabet.length}-character pool)` : `${passphraseWordCount} words · ${passphraseWords.length} choices per word`}</small></span><strong>{generatedEntropyBits} bits</strong></div>}
            {generatorOpen && <section className="password-generator" aria-label="Password generator">
              <div className="generator-heading"><b>Generate {generatorMode}</b><span>{generatorMode === 'password' ? `${passwordAlphabet.length} possible characters` : `${passphraseWords.length} possible words`}</span></div>
              <div className="generator-modes" role="group" aria-label="Secret generator type">
                <button type="button" className={generatorMode === 'password' ? 'selected' : ''} onClick={() => { setGeneratorMode('password'); setGeneratedEntropyBits(null) }}>Password</button>
                <button type="button" className={generatorMode === 'passphrase' ? 'selected' : ''} onClick={() => { setGeneratorMode('passphrase'); setGeneratedEntropyBits(null) }}>Passphrase</button>
              </div>
              {generatorMode === 'password' ? <>
                <label className="generator-length">Length <output>{passwordLength}</output><input type="range" min="8" max="64" value={passwordLength} onChange={(event) => { setPasswordLength(Number(event.target.value)); setGeneratedEntropyBits(null) }} /></label>
                <div className="generator-options">
                  <label><input type="checkbox" checked={characterOptions.lowercase} onChange={(event) => { setCharacterOptions((options) => ({ ...options, lowercase: event.target.checked })); setGeneratedEntropyBits(null) }} /> Lowercase</label>
                  <label><input type="checkbox" checked={characterOptions.uppercase} onChange={(event) => { setCharacterOptions((options) => ({ ...options, uppercase: event.target.checked })); setGeneratedEntropyBits(null) }} /> Uppercase</label>
                  <label><input type="checkbox" checked={characterOptions.numbers} onChange={(event) => { setCharacterOptions((options) => ({ ...options, numbers: event.target.checked })); setGeneratedEntropyBits(null) }} /> Numbers</label>
                  <label><input type="checkbox" checked={characterOptions.symbols} onChange={(event) => { setCharacterOptions((options) => ({ ...options, symbols: event.target.checked })); setGeneratedEntropyBits(null) }} /> Symbols</label>
                </div>
              </> : <label className="generator-length">Words <output>{passphraseWordCount}</output><input type="range" min="4" max="20" value={passphraseWordCount} onChange={(event) => { setPassphraseWordCount(Number(event.target.value)); setGeneratedEntropyBits(null) }} /></label>}
              <div className="generator-footer"><span>Quality: {entropyQuality} · {generatorMode === 'password' ? `${passwordLength} characters; character sets: ${selectedCharacterSets.join(', ') || 'none'}` : `${passphraseWordCount} words`} · Estimated entropy: {estimatedEntropyBits} bits</span><button className="generate-button" type="button" onClick={generateDraftSecret} disabled={generatorMode === 'password' && !passwordAlphabet}><RefreshCw size={15} /> Generate</button></div>
            </section>}
            <label className="dialog-field">TOTP seed or otpauth URI<input type="password" autoComplete="off" value={newEntryDraft.totp} onChange={(event) => setNewEntryDraft((draft) => ({ ...draft, totp: event.target.value }))} placeholder="Optional" /></label>
            <label className="dialog-field">Website<input type="text" inputMode="url" value={newEntryDraft.url} onChange={(event) => setNewEntryDraft((draft) => ({ ...draft, url: event.target.value }))} /></label>
            <label className="dialog-field">Notes<textarea rows={3} value={newEntryDraft.notes} onChange={(event) => setNewEntryDraft((draft) => ({ ...draft, notes: event.target.value }))} /></label>
            {entrySaveError && <p className="form-error" role="alert">{entrySaveError}</p>}
            <footer className="entry-dialog-actions"><button className="cancel-button" type="button" onClick={closeEntryDialog} disabled={savingEntry}>Cancel</button><button className="save-entry-button" type="submit" disabled={!newEntryDraft.title.trim() || savingEntry}>{savingEntry ? <span className="spinner" /> : <Save size={16} />}{savingEntry ? 'Saving' : 'Save entry'}</button></footer>
          </form>
        </section>
      </div>}
      {settingsOpen && <SettingsDialog preferences={preferences} onClose={() => setSettingsOpen(false)} onSave={savePreferences} />}
      {waitingForYubiKeyTouch && !vaultSecurityOpen && <div className="yubikey-touch-overlay" role="status" aria-live="assertive" aria-atomic="true">
        <div className="yubikey-touch-card"><Fingerprint size={44} aria-hidden="true" /><b>Touch your YubiKey now</b><span>Touch the key when it flashes to continue.</span></div>
      </div>}
    </main>
  )
}

export default App

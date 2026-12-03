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
  autoLockMinutes: number
  quickUnlockEnabled: boolean
  quickUnlockAvailable: boolean
  yubiKeySlot: '1' | '2'
}

const defaultPreferences: AppPreferences = {
  credentialClipboardSeconds: 15,
  totpClipboardSeconds: 15,
  autoLockMinutes: 5,
  quickUnlockEnabled: false,
  quickUnlockAvailable: false,
  yubiKeySlot: '1',
}

function listEntries(database: Kdbx): VaultEntry[] {
  return Array.from(database.getDefaultGroup().allEntries(), (entry) => ({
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

function randomBelow(limit: number) {
  const cutoff = Math.floor(256 / limit) * limit
  const byte = new Uint8Array(1)
  do {
    crypto.getRandomValues(byte)
  } while (byte[0] >= cutoff)
  return byte[0] % limit
}

function generateSecurePassword(length: number, alphabet: string) {
  return Array.from({ length }, () => alphabet[randomBelow(alphabet.length)]).join('')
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
          <label className="settings-field">Lock vault after inactivity
            <select value={draft.autoLockMinutes} onChange={(event) => setDraft((current) => ({ ...current, autoLockMinutes: Number(event.target.value) }))}>
              <option value={0}>Never</option><option value={1}>1 minute</option><option value={5}>5 minutes</option><option value={10}>10 minutes</option><option value={15}>15 minutes</option><option value={30}>30 minutes</option><option value={60}>60 minutes</option>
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
        const algorithm = settings.get('otpHashMode')?.toUpperCase().replace(/^SHA/, 'SHA') || 'SHA1'
        return new otpAuth.TOTP({
          secret: key,
          algorithm: algorithm === 'SHA256' || algorithm === 'SHA512' ? algorithm : 'SHA1',
          digits: Number(settings.get('size')) || 6,
          period: Number(settings.get('step')) || 30,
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
  const [recentVaultName, setRecentVaultName] = useState('')
  const [database, setDatabase] = useState<Kdbx | null>(null)
  const [entries, setEntries] = useState<VaultEntry[]>([])
  const [vaultName, setVaultName] = useState('')
  const [masterPassword, setMasterPassword] = useState('')
  const [useYubiKey, setUseYubiKey] = useState(true)
  const [slot, setSlot] = useState<'1' | '2'>('1')
  const [preferences, setPreferences] = useState(defaultPreferences)
  const [quickUnlockAvailable, setQuickUnlockAvailable] = useState(false)
  const [quickUnlockMode, setQuickUnlockMode] = useState(false)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')
  const [activeGroup, setActiveGroup] = useState('All entries')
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
  const [passwordLength, setPasswordLength] = useState(24)
  const [characterOptions, setCharacterOptions] = useState({ lowercase: true, uppercase: true, numbers: true, symbols: true })
  const [generatedEntropyBits, setGeneratedEntropyBits] = useState<number | null>(null)
  const [totpState, setTotpState] = useState<{ entryId: string; value: OTPAuthTypes.TOTP | null }>({ entryId: '', value: null })
  const otpClipboardTimer = useRef<number | null>(null)
  const credentialClipboardTimer = useRef<number | null>(null)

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
      setQuickUnlockMode(savedPreferences.quickUnlockAvailable)
      if (recentVault.ok) {
        const data = new Uint8Array(recentVault.data).buffer as ArrayBuffer
        setFile(new File([data], recentVault.name, { type: 'application/octet-stream' }))
        setRecentVaultName(recentVault.name)
      }
    }).catch(() => {})
    return () => { active = false }
  }, [])

  useEffect(() => {
    if (!database || preferences.autoLockMinutes === 0) return
    let timeout = 0
    const lockForInactivity = () => {
      setDatabase(null)
      setEntries([])
      setVaultName('')
      setActiveEntry(null)
      setQuery('')
      setShowMasterPassword(false)
      setShowPassword(false)
      setMasterPassword('')
      setQuickUnlockMode(quickUnlockAvailable)
    }
    const resetTimer = () => {
      window.clearTimeout(timeout)
      timeout = window.setTimeout(lockForInactivity, preferences.autoLockMinutes * 60_000)
    }
    const activityEvents: Array<keyof WindowEventMap> = ['pointerdown', 'keydown', 'wheel', 'touchstart']
    activityEvents.forEach((name) => window.addEventListener(name, resetTimer, { passive: true }))
    resetTimer()
    return () => {
      window.clearTimeout(timeout)
      activityEvents.forEach((name) => window.removeEventListener(name, resetTimer))
    }
  }, [database, preferences.autoLockMinutes, quickUnlockAvailable])

  useEffect(() => () => {
    if (otpClipboardTimer.current !== null) window.clearTimeout(otpClipboardTimer.current)
    if (credentialClipboardTimer.current !== null) window.clearTimeout(credentialClipboardTimer.current)
  }, [])

  const groups = useMemo(
    () => ['All entries', ...new Set(entries.map((entry) => entry.groupName).sort())],
    [entries],
  )

  const availableGroups = useMemo<KdbxGroup[]>(() => {
    if (!database) return []
    const rootGroup = database.getDefaultGroup()
    const groupsById = new Map<string, KdbxGroup>([[rootGroup.uuid.id, rootGroup]])
    for (const group of rootGroup.allGroups()) groupsById.set(group.uuid.id, group)
    return Array.from(groupsById.values())
  }, [database])

  const passwordAlphabet = Object.entries(characterOptions)
    .filter(([setName, enabled]) => enabled && setName in characterSets)
    .map(([setName]) => characterSets[setName as keyof typeof characterSets])
    .join('')

  const visibleEntries = useMemo(() => {
    const normalizedQuery = query.trim().toLocaleLowerCase()
    return entries.filter((entry) => {
      const inGroup = activeGroup === 'All entries' || entry.groupName === activeGroup
      const matchesQuery = [readField(entry.record, 'Title'), readField(entry.record, 'UserName'), readField(entry.record, 'URL'), entry.groupName]
        .some((value) => value.toLocaleLowerCase().includes(normalizedQuery))
      return inGroup && matchesQuery
    })
  }, [activeGroup, entries, query])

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
    setFile(new File([data], result.name, { type: 'application/octet-stream' }))
    setError('')
  }

  async function unlockVault(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!file || !masterPassword) return

    setBusy(true)
    setError('')
    try {
      let passwordToUse = masterPassword
      if (quickUnlockMode) {
        if (!window.vaultBridge) throw new Error('Quick unlock is only available in the desktop app.')
        const verification = await window.vaultBridge.verifyQuickUnlock(masterPassword)
        if (!verification.ok) throw new Error(verification.error)
        passwordToUse = verification.password
      }

      let yubikeyWasUsed = false
      const challengeResponse = useYubiKey || quickUnlockMode
        ? async (challenge: ArrayBuffer) => {
            if (!window.vaultBridge) throw new Error('Open the desktop app to use a YubiKey.')
            const result = await window.vaultBridge.yubiKeyChallenge(toHex(new Uint8Array(challenge)), slot)
            if (!result.ok) throw new Error(result.error)
            yubikeyWasUsed = true
            return fromHex(result.response).buffer as ArrayBuffer
          }
        : undefined
      const credentials = new KdbxCredentials(ProtectedValue.fromString(passwordToUse), null, challengeResponse)
      const opened = await Kdbx.load(await file.arrayBuffer(), credentials)
      if (quickUnlockMode && !yubikeyWasUsed) {
        throw new Error('Quick unlock requires a database protected with YubiKey challenge-response.')
      }
      setClock(Date.now())
      if (window.vaultBridge) {
        try {
          const remembered = await window.vaultBridge.rememberLastVault(file)
          if (remembered.ok) setRecentVaultName(remembered.name)
          if (!quickUnlockMode && preferences.quickUnlockEnabled && yubikeyWasUsed) {
            const stored = await window.vaultBridge.storeQuickUnlockPassword(passwordToUse)
            setQuickUnlockAvailable(stored.ok)
          } else if (!quickUnlockMode && preferences.quickUnlockEnabled) {
            setQuickUnlockAvailable(false)
          }
        } catch {
          if (!quickUnlockMode && preferences.quickUnlockEnabled) setQuickUnlockAvailable(false)
        }
      }
      setDatabase(opened)
      setEntries(listEntries(opened))
      setVaultName(file.name)
      setMasterPassword('')
      setQuickUnlockMode(false)
      setShowMasterPassword(false)
      setQuery('')
      setActiveGroup('All entries')
      setActiveEntry(null)
      setTotpState({ entryId: '', value: null })
      setShowPassword(false)
    } catch (unlockError) {
      setError(unlockErrorMessage(unlockError))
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
      window.setTimeout(() => setCopied(''), 1400)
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
        autoLockMinutes: nextPreferences.autoLockMinutes,
        quickUnlockEnabled: nextPreferences.quickUnlockEnabled,
        yubiKeySlot: nextSlot,
      })
      if (result.ok) setPreferences(result.preferences)
    }
  }

  function openEntryDialog() {
    if (!database) return
    const rootGroup = database.getDefaultGroup()
    const targetGroup = activeGroup === 'All entries'
      ? rootGroup
      : availableGroups.find((group) => group.name === activeGroup) ?? rootGroup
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

  function generateDraftPassword() {
    if (!passwordAlphabet) {
      setEntrySaveError('Select at least one character set.')
      return
    }
    const password = generateSecurePassword(passwordLength, passwordAlphabet)
    setNewEntryDraft((draft) => ({ ...draft, password }))
    setShowNewPassword(true)
    setGeneratedEntropyBits(Math.floor(passwordLength * Math.log2(passwordAlphabet.length)))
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

      setEntries(listEntries(database))
      setActiveEntry(createdEntry)
      setQuery('')
      setActiveGroup('All entries')
      closeEntryDialog()
    } catch (saveError) {
      if (createdEntry) database.remove(createdEntry)
      setEntrySaveError(saveError instanceof Error ? saveError.message : 'Could not save this entry.')
    } finally {
      setSavingEntry(false)
    }
  }

  function lockVault() {
    setDatabase(null)
    setEntries([])
    setVaultName('')
    setActiveEntry(null)
    setTotpState({ entryId: '', value: null })
    setQuery('')
    setShowMasterPassword(false)
    setShowPassword(false)
    setMasterPassword('')
    setQuickUnlockMode(quickUnlockAvailable)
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
                <input id="vault-file" type="file" accept=".kdbx,application/octet-stream" onChange={(event) => { setFile(event.target.files?.[0] ?? null); setError('') }} />
              </label>
              {recentVaultName && !file && <button className="recent-vault-button" type="button" onClick={() => void reopenLastVault()}><History size={15} /><span>Open recent <b>{recentVaultName}</b></span><ArrowUpRight size={14} /></button>}
              {quickUnlockAvailable && <button className="quick-unlock-toggle" type="button" onClick={() => { setQuickUnlockMode((mode) => !mode); setMasterPassword(''); setError('') }}>{quickUnlockMode ? 'Use full master password' : 'Quick unlock'}</button>}
              <label className="field-label" htmlFor="master-password">{quickUnlockMode ? 'Last 3 characters of master password' : 'Master password'}</label>
              <div className="password-input-wrap"><input id="master-password" type={showMasterPassword ? 'text' : 'password'} autoComplete={quickUnlockMode ? 'off' : 'current-password'} maxLength={quickUnlockMode ? 3 : undefined} value={masterPassword} onChange={(event) => setMasterPassword(event.target.value)} placeholder={quickUnlockMode ? 'Enter the final 3 characters' : 'Enter your master password'} required /><button type="button" className="reveal-button" onClick={() => setShowMasterPassword((visible) => !visible)} aria-label={showMasterPassword ? 'Hide master password' : 'Show master password'} title={showMasterPassword ? 'Hide master password' : 'Show master password'}>{showMasterPassword ? <EyeOff size={16} /> : <Eye size={16} />}</button></div>
              <div className="hardware-row">
                <div className="hardware-copy"><span className="yubi-icon"><Fingerprint size={17} /></span><span><b>YubiKey challenge-response</b><small>Use the key configured for this vault</small></span></div>
                <label className="switch" aria-label="Use YubiKey challenge-response"><input type="checkbox" checked={useYubiKey || quickUnlockMode} disabled={quickUnlockMode} onChange={(event) => setUseYubiKey(event.target.checked)} /><span className="switch-track" /></label>
              </div>
              {(useYubiKey || quickUnlockMode) && <div className="slot-row"><span>OTP slot</span><div className="segmented-control" role="group" aria-label="YubiKey OTP slot">
                <button type="button" className={slot === '1' ? 'selected' : ''} onClick={() => void selectYubiKeySlot('1')}>1 · Short press</button>
                <button type="button" className={slot === '2' ? 'selected' : ''} onClick={() => void selectYubiKeySlot('2')}>2 · Long press</button>
              </div></div>}
              {quickUnlockMode && <p className="quick-unlock-note">YubiKey challenge-response is still required.</p>}
              {error && <p className="form-error" role="alert">{error}</p>}
              <button className="unlock-button" type="submit" disabled={!file || !masterPassword || busy}>
                {busy ? <span className="spinner" /> : <LockKeyhole size={17} />}
                {busy ? 'Unlocking vault' : 'Unlock vault'}
                {!busy && <ArrowUpRight size={16} />}
              </button>
            </form>
            <div className="panel-foot"><ShieldCheck size={14} /> Vault contents are processed on this device only</div>
          </div>
        </section>
        <footer className="page-footer"><span>Latch · Local password vault</span><span>NO TELEMETRY <i /> NO CLOUD</span></footer>
        {settingsOpen && <SettingsDialog preferences={preferences} onClose={() => setSettingsOpen(false)} onSave={savePreferences} />}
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
          {groups.map((group) => {
            const Icon = group === 'All entries' ? KeyRound : Folder
            const count = group === 'All entries' ? entries.length : entries.filter((entry) => entry.groupName === group).length
            return <button key={group} className={activeGroup === group ? 'active' : ''} onClick={() => setActiveGroup(group)}><Icon size={16} /><span>{group}</span><small>{count}</small></button>
          })}
        </nav>
        <div className="sidebar-bottom">
          <div className="encryption-note"><ShieldCheck size={15} /><span>Encrypted at rest<br /><b>Protected by your key</b></span></div>
          <button className="lock-action" onClick={lockVault}><LogOut size={15} /> Lock vault</button>
        </div>
      </aside>
      <section className="entries-column">
        <div className="entries-header"><div><p className="eyebrow">DATABASE</p><h1>{activeGroup}</h1></div><div className="entry-actions"><span className="entry-count">{visibleEntries.length} {visibleEntries.length === 1 ? 'item' : 'items'}</span><button className="add-entry-button" type="button" onClick={openEntryDialog} aria-label="Add entry" title="Add entry"><Plus size={18} /></button></div></div>
        <label className="search-box"><Search size={16} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search vault" /><kbd>Ctrl K</kbd></label>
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
          <header className="detail-topbar"><span className="secure-label"><span /> SECURE SESSION</span><div className="detail-toolbar"><button className="icon-button" onClick={() => setSettingsOpen(true)} aria-label="Settings" title="Settings"><Settings2 size={17} /></button><button className="icon-button" onClick={lockVault} aria-label="Lock vault" title="Lock vault"><LogOut size={17} /></button></div></header>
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
      {entryDialogOpen && <div className="entry-dialog-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) closeEntryDialog() }}>
        <section className="entry-dialog" role="dialog" aria-modal="true" aria-labelledby="entry-dialog-title">
          <header className="entry-dialog-header"><div><p className="eyebrow">DATABASE ENTRY</p><h2 id="entry-dialog-title">Add entry</h2></div><button className="icon-button" type="button" onClick={closeEntryDialog} aria-label="Close dialog" title="Close dialog"><X size={18} /></button></header>
          <form className="entry-form" onSubmit={saveNewEntry}>
            <div className="entry-form-grid">
              <label className="dialog-field">Title<input autoFocus value={newEntryDraft.title} onChange={(event) => setNewEntryDraft((draft) => ({ ...draft, title: event.target.value }))} required /></label>
              <label className="dialog-field">Group<select value={targetGroupId} onChange={(event) => setTargetGroupId(event.target.value)}>{availableGroups.map((group) => <option key={group.uuid.id} value={group.uuid.id}>{group.name || 'Root'}</option>)}</select></label>
            </div>
            <label className="dialog-field">Username<input autoComplete="off" value={newEntryDraft.username} onChange={(event) => setNewEntryDraft((draft) => ({ ...draft, username: event.target.value }))} /></label>
            <label className="dialog-field">Password</label>
            <div className="new-password-wrap"><input type={showNewPassword ? 'text' : 'password'} autoComplete="new-password" value={newEntryDraft.password} onChange={(event) => { setNewEntryDraft((draft) => ({ ...draft, password: event.target.value })); setGeneratedEntropyBits(null) }} /><button className="icon-button" type="button" onClick={() => setShowNewPassword((visible) => !visible)} aria-label={showNewPassword ? 'Hide new password' : 'Show new password'} title={showNewPassword ? 'Hide password' : 'Show password'}>{showNewPassword ? <EyeOff size={17} /> : <Eye size={17} />}</button><button className={`icon-button generator-toggle ${generatorOpen ? 'active' : ''}`} type="button" onClick={() => setGeneratorOpen((open) => !open)} aria-label="Password generator" title="Password generator"><RefreshCw size={17} /></button></div>
            {generatedEntropyBits !== null && <div className="entropy-summary"><span>Generated password entropy</span><strong>{generatedEntropyBits} bits</strong></div>}
            {generatorOpen && <section className="password-generator" aria-label="Password generator">
              <div className="generator-heading"><b>Generate password</b><span>{passwordAlphabet.length} characters</span></div>
              <label className="generator-length">Length <output>{passwordLength}</output><input type="range" min="8" max="64" value={passwordLength} onChange={(event) => { setPasswordLength(Number(event.target.value)); setGeneratedEntropyBits(null) }} /></label>
              <div className="generator-options">
                <label><input type="checkbox" checked={characterOptions.lowercase} onChange={(event) => { setCharacterOptions((options) => ({ ...options, lowercase: event.target.checked })); setGeneratedEntropyBits(null) }} /> Lowercase</label>
                <label><input type="checkbox" checked={characterOptions.uppercase} onChange={(event) => { setCharacterOptions((options) => ({ ...options, uppercase: event.target.checked })); setGeneratedEntropyBits(null) }} /> Uppercase</label>
                <label><input type="checkbox" checked={characterOptions.numbers} onChange={(event) => { setCharacterOptions((options) => ({ ...options, numbers: event.target.checked })); setGeneratedEntropyBits(null) }} /> Numbers</label>
                <label><input type="checkbox" checked={characterOptions.symbols} onChange={(event) => { setCharacterOptions((options) => ({ ...options, symbols: event.target.checked })); setGeneratedEntropyBits(null) }} /> Symbols</label>
              </div>
              <div className="generator-footer"><span>{passwordAlphabet ? `Estimated entropy: ${Math.floor(passwordLength * Math.log2(passwordAlphabet.length))} bits` : 'Select a character set'}</span><button className="generate-button" type="button" onClick={generateDraftPassword} disabled={!passwordAlphabet}><RefreshCw size={15} /> Generate</button></div>
            </section>}
            <label className="dialog-field">TOTP seed or otpauth URI<input type="password" autoComplete="off" value={newEntryDraft.totp} onChange={(event) => setNewEntryDraft((draft) => ({ ...draft, totp: event.target.value }))} placeholder="Optional" /></label>
            <label className="dialog-field">Website<input type="url" value={newEntryDraft.url} onChange={(event) => setNewEntryDraft((draft) => ({ ...draft, url: event.target.value }))} /></label>
            <label className="dialog-field">Notes<textarea rows={3} value={newEntryDraft.notes} onChange={(event) => setNewEntryDraft((draft) => ({ ...draft, notes: event.target.value }))} /></label>
            {entrySaveError && <p className="form-error" role="alert">{entrySaveError}</p>}
            <footer className="entry-dialog-actions"><button className="cancel-button" type="button" onClick={closeEntryDialog} disabled={savingEntry}>Cancel</button><button className="save-entry-button" type="submit" disabled={!newEntryDraft.title.trim() || savingEntry}>{savingEntry ? <span className="spinner" /> : <Save size={16} />}{savingEntry ? 'Saving' : 'Save entry'}</button></footer>
          </form>
        </section>
      </div>}
      {settingsOpen && <SettingsDialog preferences={preferences} onClose={() => setSettingsOpen(false)} onSave={savePreferences} />}
    </main>
  )
}

export default App

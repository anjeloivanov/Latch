const { app, BrowserWindow, clipboard, ClipboardItem, dialog, ipcMain, Menu, protocol, safeStorage } = require('electron')
const { execFile } = require('node:child_process')
const { createHash, randomUUID, timingSafeEqual } = require('node:crypto')
const fsSync = require('node:fs')
const fs = require('node:fs/promises')
const os = require('node:os')
const { promisify } = require('node:util')
const path = require('node:path')

protocol.registerSchemesAsPrivileged([
  {
    scheme: 'app',
    privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true, stream: true },
  },
])

app.disableHardwareAcceleration()

const execFileAsync = promisify(execFile)
const isDevelopment = process.argv.includes('--dev')
let clipboardClearTimer = null
let clipboardClearToken = 0
let startupPhase = 'main-process-start'
let startupDiagnosticsActive = process.platform === 'win32'
let startupDiagnosticPath = null
let openVaultRecord = null
let quickUnlockFailedAttempts = 0
const maxQuickUnlockAttempts = 5
const maxVaultBytes = 100 * 1024 * 1024
const maxKeyFileBytes = 1024 * 1024

function getStartupDiagnosticPath() {
  if (!startupDiagnosticPath) {
    try {
      startupDiagnosticPath = path.join(app.getPath('userData'), 'startup-diagnostics.log')
    } catch {
      startupDiagnosticPath = path.join(os.tmpdir(), 'Latch-startup-diagnostics.log')
    }
  }
  return startupDiagnosticPath
}

function recordStartupDiagnostic(event, details = {}) {
  if (!startupDiagnosticsActive) return
  const record = JSON.stringify({ timestamp: new Date().toISOString(), event, ...details })
  try {
    fsSync.appendFileSync(getStartupDiagnosticPath(), `${record}\n`, 'utf8')
  } catch (error) {
    console.error('Could not write Latch startup diagnostics:', error)
  }
}

function setStartupPhase(phase, details) {
  startupPhase = phase
  recordStartupDiagnostic(phase, details)
}

if (startupDiagnosticsActive) {
  try {
    const logPath = getStartupDiagnosticPath()
    fsSync.mkdirSync(path.dirname(logPath), { recursive: true })
    fsSync.writeFileSync(logPath, '', 'utf8')
  } catch (error) {
    console.error('Could not initialize Latch startup diagnostics:', error)
  }
}
recordStartupDiagnostic('app-start', {
  version: app.getVersion(),
  electron: process.versions.electron,
  architecture: process.arch,
})

app.on('child-process-gone', (_event, details) => {
  recordStartupDiagnostic('child-process-gone', {
    phase: startupPhase,
    type: details?.type,
    reason: details?.reason,
    exitCode: details?.exitCode,
  })
})

async function findPythonYkmanExecutables() {
  const searchRoots = [
    process.env.APPDATA && path.join(process.env.APPDATA, 'Python'),
    process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs', 'Python'),
    process.env.ProgramW6432,
    process.env.ProgramFiles,
    process.env['ProgramFiles(x86)'],
  ].filter(Boolean)
  const executables = []

  for (const root of searchRoots) {
    let entries
    try {
      entries = await fs.readdir(root, { withFileTypes: true })
    } catch {
      continue
    }

    for (const entry of entries) {
      if (entry.isDirectory() && /^Python\d+$/i.test(entry.name)) {
        executables.push(path.join(root, entry.name, 'Scripts', 'ykman.exe'))
      }
    }
  }

  return executables
}

function fingerprint(data) {
  return createHash('sha256').update(data).digest('hex')
}

function isTrustedSender(event) {
  const frame = event?.senderFrame
  if (!frame || frame !== event.sender?.mainFrame) return false
  try {
    const parsed = new URL(frame.url)
    return isDevelopment
      ? parsed.origin === 'http://127.0.0.1:5173'
      : parsed.protocol === 'app:' && parsed.hostname === 'latch'
  } catch {
    return false
  }
}

function normalizeVaultPath(filePath) {
  return process.platform === 'win32'
    ? path.resolve(filePath).toLowerCase()
    : path.resolve(filePath)
}

async function writeSensitiveClipboardText(text) {
  if (process.platform === 'win32' && typeof ClipboardItem === 'function') {
    const zeroDword = new Blob([new Uint8Array(4)])
    try {
      await clipboard.write([
        new ClipboardItem({
          'text/plain': new Blob([text], { type: 'text/plain' }),
          'electron application/osclipboard;format="ExcludeClipboardContentFromMonitorProcessing"': zeroDword,
          'electron application/osclipboard;format="CanIncludeInClipboardHistory"': zeroDword,
          'electron application/osclipboard;format="CanUploadToCloudClipboard"': zeroDword,
        }),
      ])
      return
    } catch {
      // Fall back to standard plain-text write if custom OS formats are rejected.
    }
  }
  await clipboard.writeText(text)
}

ipcMain.handle('clipboard:copy', async (event, text, clearAfterSeconds) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (typeof text !== 'string') return { ok: false, error: 'Clipboard value must be text.' }
  if (![0, 5, 10, 15, 30, 60].includes(clearAfterSeconds)) {
    return { ok: false, error: 'Invalid clipboard timer setting.' }
  }

  if (clipboardClearTimer) {
    clearTimeout(clipboardClearTimer)
    clipboardClearTimer = null
  }
  const token = ++clipboardClearToken
  await writeSensitiveClipboardText(text)
  if (clearAfterSeconds > 0) {
    clipboardClearTimer = setTimeout(async () => {
      try {
        const currentText = await clipboard.readText()
        if (token === clipboardClearToken && currentText === text) {
          clipboard.clear()
        }
      } catch {
        // Ignore clipboard read errors during scheduled clear.
      } finally {
        if (token === clipboardClearToken) clipboardClearTimer = null
      }
    }, clearAfterSeconds * 1000)
  }
  return { ok: true }
})

const defaultPreferences = {
  credentialClipboardSeconds: 15,
  totpClipboardSeconds: 15,
  quickUnlockEnabled: false,
  yubiKeySlot: '1',
}

const allowedClipboardIntervals = new Set([0, 5, 10, 15, 30, 60])

function preferencesPath() {
  return path.join(app.getPath('userData'), 'preferences.json')
}

function quickUnlockPath() {
  return path.join(app.getPath('userData'), 'quick-unlock.bin')
}

async function readPreferences() {
  try {
    const stored = JSON.parse(await fs.readFile(preferencesPath(), 'utf8'))
    return {
      totpClipboardSeconds: allowedClipboardIntervals.has(stored.totpClipboardSeconds)
        ? stored.totpClipboardSeconds
        : defaultPreferences.totpClipboardSeconds,
      credentialClipboardSeconds: allowedClipboardIntervals.has(stored.credentialClipboardSeconds)
        ? stored.credentialClipboardSeconds
        : defaultPreferences.credentialClipboardSeconds,
      quickUnlockEnabled: stored.quickUnlockEnabled === true,
      yubiKeySlot: stored.yubiKeySlot === '2' ? '2' : '1',
    }
  } catch {
    return { ...defaultPreferences }
  }
}

async function hasQuickUnlockCredential() {
  try {
    if (!await safeStorage.isAsyncEncryptionAvailable()) return false
    await fs.access(quickUnlockPath())
    return true
  } catch {
    return false
  }
}

async function storeQuickUnlockPassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('A non-empty master password is required.')
  }
  if (Array.from(password).length < 3) throw new Error('The master password must contain at least three characters for quick unlock.')
  const preferences = await readPreferences()
  if (!preferences.quickUnlockEnabled) throw new Error('Quick unlock is disabled in settings.')
  if (!await safeStorage.isAsyncEncryptionAvailable()) {
    throw new Error('OS-backed secure storage is unavailable; quick unlock was not enabled.')
  }
  const activeRecord = openVaultRecord ?? await getRememberedVaultRecord()
  if (!activeRecord?.path) {
    throw new Error('No vault location is available for quick unlock.')
  }
  const payload = JSON.stringify({
    password,
    vaultPath: normalizeVaultPath(activeRecord.path),
  })
  const encrypted = await safeStorage.encryptStringAsync(payload)
  await writeAtomically(quickUnlockPath(), encrypted, 0o600)
  quickUnlockFailedAttempts = 0
}

async function clearQuickUnlockCredential() {
  quickUnlockFailedAttempts = 0
  await fs.rm(quickUnlockPath(), { force: true })
}

async function getRememberedVaultRecord() {
  try {
    const saved = JSON.parse(await fs.readFile(path.join(app.getPath('userData'), 'last-vault.json'), 'utf8'))
    if (typeof saved?.path !== 'string' || path.extname(saved.path).toLowerCase() !== '.kdbx') return null
    return {
      path: saved.path,
      fingerprint: typeof saved.fingerprint === 'string' && /^[0-9a-f]{64}$/i.test(saved.fingerprint)
        ? saved.fingerprint.toLowerCase()
        : null,
    }
  } catch {
    return null
  }
}

async function getRememberedVaultPath() {
  const saved = await getRememberedVaultRecord()
  return saved?.path ?? null
}

async function writeLastVaultRecord(filePath, vaultFingerprint) {
  const settingsPath = path.join(app.getPath('userData'), 'last-vault.json')
  await writeAtomically(settingsPath, JSON.stringify({ path: filePath, fingerprint: vaultFingerprint }), 0o600)
}

async function rememberVaultPath(filePath) {
  if (typeof filePath !== 'string' || !filePath || path.extname(filePath).toLowerCase() !== '.kdbx') {
    throw new Error('Choose a KDBX file.')
  }
  const stat = await fs.stat(filePath)
  if (!stat.isFile()) throw new Error('The selected vault is not a file.')
  if (stat.size > maxVaultBytes) throw new Error('The selected vault exceeds the maximum supported size (100 MB).')
  const contents = await fs.readFile(filePath)
  const vaultFingerprint = fingerprint(contents)
  await writeLastVaultRecord(filePath, vaultFingerprint)
  openVaultRecord = { path: filePath, fingerprint: vaultFingerprint }
  return path.basename(filePath)
}

async function writeAtomically(filePath, data, mode = 0o600) {
  const temporaryPath = path.join(path.dirname(filePath), `.${path.basename(filePath)}.latch-${process.pid}-${randomUUID()}.tmp`)
  let temporaryFile
  try {
    temporaryFile = await fs.open(temporaryPath, 'wx', mode)
    await temporaryFile.writeFile(data)
    await temporaryFile.sync()
    await temporaryFile.close()
    temporaryFile = null
    await fs.rename(temporaryPath, filePath)
  } catch (error) {
    if (temporaryFile) await temporaryFile.close().catch(() => {})
    await fs.rm(temporaryPath, { force: true }).catch(() => {})
    throw error
  }
}

function createWindow() {
  setStartupPhase('window-created')
  const window = new BrowserWindow({
    width: 1380,
    height: 900,
    minWidth: 760,
    minHeight: 620,
    backgroundColor: '#f3f4f0',
    title: 'Latch',
    icon: path.join(__dirname, '..', 'build', 'icon.ico'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  })

  const rendererDiagnostics = []
  const addRendererDiagnostic = (message) => {
    if (rendererDiagnostics.length === 8) rendererDiagnostics.shift()
    rendererDiagnostics.push(message)
  }
  window.webContents.on('console-message', (_event, details) => {
    if (details.level === 'warning' || details.level === 'error') {
      addRendererDiagnostic(`${details.level}: ${details.message} (${details.sourceId}:${details.lineNumber})`)
      recordStartupDiagnostic('renderer-console-message', {
        level: details.level,
        lineNumber: details.lineNumber,
      })
    }
  })
  window.webContents.on('preload-error', (_event, preloadPath, error) => {
    addRendererDiagnostic(`Preload error in ${preloadPath}: ${error.message}`)
    recordStartupDiagnostic('preload-error', { errorName: error.name })
  })
  window.webContents.on('did-start-navigation', (_event, _url, _isInPlace, isMainFrame) => {
    if (isMainFrame) setStartupPhase('main-frame-navigation-started')
  })
  window.webContents.on('dom-ready', () => {
    setStartupPhase('dom-ready')
  })
  window.webContents.on('did-finish-load', () => {
    setStartupPhase('did-finish-load')
    startupDiagnosticsActive = false
  })
  window.webContents.on('did-fail-load', (_event, errorCode, errorDescription, validatedURL, isMainFrame) => {
    recordStartupDiagnostic('did-fail-load', { errorCode, isMainFrame })
    if (isMainFrame) {
      dialog.showErrorBox(
        'Latch could not load',
        `${errorDescription} (${errorCode})\n${validatedURL}`,
      )
    }
  })
  window.webContents.on('render-process-gone', (_event, details) => {
    recordStartupDiagnostic('renderer-process-gone', {
      phase: startupPhase,
      reason: details.reason,
      exitCode: details.exitCode,
    })
    const diagnostics = rendererDiagnostics.join('\n')
    dialog.showErrorBox(
      'Latch renderer stopped',
      `Reason: ${details.reason}\nExit code: ${details.exitCode}\nStartup phase: ${startupPhase}\nDiagnostic log: ${getStartupDiagnosticPath()}${diagnostics ? `\n\nRecent renderer messages:\n${diagnostics}` : ''}`,
    )
  })

  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  window.webContents.on('will-navigate', (event) => event.preventDefault())

  if (isDevelopment) {
    void window.loadURL('http://127.0.0.1:5173')
  } else {
    void window.loadURL('app://latch/index.html').catch((error) => {
      console.error('Failed to load Latch:', error)
      dialog.showErrorBox('Latch could not start', error.message)
    })
  }
}

function registerAppProtocol() {
  protocol.registerSource('app', {
    routes: [{
      match: { host: 'latch' },
      source: {
        type: 'directory',
        root: path.join(app.getAppPath(), 'dist'),
        index: 'index.html',
      },
    }],
  })
}

ipcMain.handle('yubikey:challenge', async (event, challengeHex, slot) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (typeof challengeHex !== 'string' || !/^(?:[0-9a-f]{2}){1,64}$/i.test(challengeHex)) {
    return { ok: false, error: 'Invalid YubiKey challenge.' }
  }
  if (slot !== '1' && slot !== '2') return { ok: false, error: 'Invalid YubiKey slot.' }

  const installRoots = [
    process.env.ProgramW6432,
    process.env.ProgramFiles,
    process.env['ProgramFiles(x86)'],
    process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs'),
  ].filter(Boolean)
  const executablePaths = process.platform === 'win32'
    ? [
        ...new Set(installRoots.flatMap((root) => [
          path.join(root, 'Yubico', 'YubiKey Manager CLI', 'ykman.exe'),
          path.join(root, 'Yubico', 'YubiKey Manager', 'ykman.exe'),
        ])),
        ...await findPythonYkmanExecutables(),
        'ykman.exe',
      ]
    : ['ykman']
  let commandResult

  for (const executable of executablePaths) {
    try {
      commandResult = await execFileAsync(
        executable,
        ['otp', 'calculate', slot, challengeHex],
        { timeout: 30000, maxBuffer: 1024, windowsHide: true },
      )
      break
    } catch (error) {
      if (error && error.code === 'ENOENT') continue
      const detail = `${error?.stderr ?? ''}\n${error?.message ?? ''}`.toLowerCase()
      if (detail.includes('timed out waiting for touch')) {
        return { ok: false, error: 'YubiKey timed out waiting for a touch. Tap the key when it flashes, then try again.' }
      }
      if (detail.includes('command rejected: no data') || detail.includes('no data')) {
        return { ok: false, error: `OTP slot ${slot} did not return a challenge response. Verify that this slot is configured for HMAC-SHA1 challenge-response.` }
      }
      return { ok: false, error: 'YubiKey challenge failed. Check that the key is connected and the selected OTP slot is configured.' }
    }
  }

  if (!commandResult) {
    return {
      ok: false,
      error: 'YubiKey Manager CLI (ykman.exe) was not found. Install the YubiKey Manager CLI or add its folder to PATH, then restart Latch.',
    }
  }
  const response = commandResult.stdout.trim().replace(/^response:\s*/i, '')
  if (!/^[0-9a-f]{40}$/i.test(response)) {
    return { ok: false, error: 'YubiKey returned an unexpected response. Check its OTP slot configuration.' }
  }
  return { ok: true, response: response.toLowerCase() }
})

ipcMain.handle('settings:get', async (event) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  const preferences = await readPreferences()
  return { ...preferences, quickUnlockAvailable: preferences.quickUnlockEnabled && await hasQuickUnlockCredential() }
})

ipcMain.handle('settings:save', async (event, requested) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  const preferences = {
    totpClipboardSeconds: allowedClipboardIntervals.has(requested?.totpClipboardSeconds)
      ? requested.totpClipboardSeconds
      : defaultPreferences.totpClipboardSeconds,
    credentialClipboardSeconds: allowedClipboardIntervals.has(requested?.credentialClipboardSeconds)
      ? requested.credentialClipboardSeconds
      : defaultPreferences.credentialClipboardSeconds,
    quickUnlockEnabled: requested?.quickUnlockEnabled === true,
    yubiKeySlot: requested?.yubiKeySlot === '2' ? '2' : '1',
  }
  try {
    await writeAtomically(preferencesPath(), JSON.stringify(preferences), 0o600)
    if (!preferences.quickUnlockEnabled) await clearQuickUnlockCredential()
    return { ok: true, preferences: { ...preferences, quickUnlockAvailable: preferences.quickUnlockEnabled && await hasQuickUnlockCredential() } }
  } catch {
    return { ok: false, error: 'Could not save settings.' }
  }
})

ipcMain.handle('quick-unlock:store-password', async (event, password) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  try {
    await storeQuickUnlockPassword(password)
    return { ok: true }
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : 'Could not enable quick unlock.' }
  }
})

ipcMain.handle('quick-unlock:clear', async (event) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  try {
    await clearQuickUnlockCredential()
    return { ok: true }
  } catch {
    return { ok: false, error: 'Could not clear quick unlock credential.' }
  }
})

ipcMain.handle('quick-unlock:verify', async (event, lastThree) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (typeof lastThree !== 'string' || Array.from(lastThree).length !== 3) {
    return { ok: false, error: 'Enter exactly the last three password characters.' }
  }
  const preferences = await readPreferences()
  if (!preferences.quickUnlockEnabled || !await hasQuickUnlockCredential()) {
    return { ok: false, error: 'Quick unlock is unavailable. Use the full master password.' }
  }

  try {
    const encrypted = await fs.readFile(quickUnlockPath())
    const decrypted = await safeStorage.decryptStringAsync(encrypted)
    let parsed
    try {
      parsed = JSON.parse(decrypted.result)
    } catch {
      await clearQuickUnlockCredential().catch(() => {})
      return { ok: false, error: 'Quick unlock needs to be set up again. Use the full master password.' }
    }
    if (typeof parsed?.password !== 'string' || typeof parsed?.vaultPath !== 'string') {
      await clearQuickUnlockCredential().catch(() => {})
      return { ok: false, error: 'Quick unlock needs to be set up again. Use the full master password.' }
    }

    const activeRecord = openVaultRecord ?? await getRememberedVaultRecord()
    if (!activeRecord?.path || normalizeVaultPath(activeRecord.path) !== parsed.vaultPath) {
      return { ok: false, error: 'Quick unlock is enrolled for a different vault. Use the full master password.' }
    }

    const expected = createHash('sha256').update(Array.from(parsed.password).slice(-3).join('')).digest()
    const received = createHash('sha256').update(lastThree).digest()
    if (!timingSafeEqual(expected, received)) {
      quickUnlockFailedAttempts += 1
      if (quickUnlockFailedAttempts >= maxQuickUnlockAttempts) {
        await clearQuickUnlockCredential().catch(() => {})
        return { ok: false, error: 'Too many failed quick unlock attempts. Use the full master password.' }
      }
      return { ok: false, error: 'Those characters did not match. Use the full master password if you cannot quick unlock.' }
    }

    quickUnlockFailedAttempts = 0
    if (decrypted.shouldReEncrypt) {
      const updated = await safeStorage.encryptStringAsync(decrypted.result)
      await writeAtomically(quickUnlockPath(), updated, 0o600)
    }
    return { ok: true, password: parsed.password }
  } catch {
    return { ok: false, error: 'Quick unlock could not access OS-protected password storage.' }
  }
})

ipcMain.handle('vault:get-last-name', async (event) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  const filePath = await getRememberedVaultPath()
  if (!filePath) return null
  try {
    await fs.access(filePath)
    return path.basename(filePath)
  } catch {
    return null
  }
})

ipcMain.handle('vault:remember-last', async (event, filePath) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  try {
    return { ok: true, name: await rememberVaultPath(filePath) }
  } catch {
    openVaultRecord = null
    return { ok: false, error: 'Could not remember this vault location.' }
  }
})

ipcMain.handle('vault:open-last', async (event) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  const filePath = await getRememberedVaultPath()
  if (!filePath) return { ok: false, error: 'No recent vault is available.' }
  try {
    const stat = await fs.stat(filePath)
    if (!stat.isFile()) return { ok: false, error: 'The recent vault is not a file.' }
    if (stat.size > maxVaultBytes) return { ok: false, error: 'The recent vault exceeds the maximum supported size (100 MB).' }
    const contents = await fs.readFile(filePath)
    const vaultFingerprint = fingerprint(contents)
    await writeLastVaultRecord(filePath, vaultFingerprint)
    openVaultRecord = { path: filePath, fingerprint: vaultFingerprint }
    return { ok: true, name: path.basename(filePath), data: Uint8Array.from(contents) }
  } catch {
    return { ok: false, error: 'The recent vault could not be found. Browse to it again.' }
  }
})

ipcMain.handle('vault:create', async (event, name, serializedVault, slot) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (typeof name !== 'string' || !name.trim()) return { ok: false, error: 'Enter a database name.' }
  if (!(serializedVault instanceof Uint8Array) || serializedVault.byteLength === 0 || serializedVault.byteLength > maxVaultBytes) {
    return { ok: false, error: 'The new database data is invalid.' }
  }
  if (slot !== '1' && slot !== '2') return { ok: false, error: 'Invalid YubiKey slot.' }

  const sanitizedBaseName = path.basename(name.trim())
    .replace(/\.kdbx$/i, '')
    .replace(/[<>:"/\\|?*]/g, '_')
    .trim() || 'Vault'
  const result = await dialog.showSaveDialog(BrowserWindow.fromWebContents(event.sender), {
    title: 'Create KeePass database',
    defaultPath: `${sanitizedBaseName}.kdbx`,
    buttonLabel: 'Create database',
    filters: [{ name: 'KeePass database', extensions: ['kdbx'] }],
  })
  if (result.canceled || !result.filePath) return { ok: false, cancelled: true }
  const filePath = result.filePath.toLowerCase().endsWith('.kdbx') ? result.filePath : `${result.filePath}.kdbx`

  try {
    await writeAtomically(filePath, Buffer.from(serializedVault), 0o600)
  } catch {
    return { ok: false, error: 'The database could not be created at the selected location.' }
  }
  const warnings = []
  try {
    await clearQuickUnlockCredential()
  } catch {
    warnings.push('The saved quick-unlock credential could not be cleared.')
  }
  try {
    const preferences = await readPreferences()
    await writeAtomically(
      preferencesPath(),
      JSON.stringify({ ...preferences, quickUnlockEnabled: false, yubiKeySlot: slot }),
      0o600,
    )
  } catch {
    warnings.push('Latch could not update the remembered YubiKey slot.')
  }
  try {
    return { ok: true, name: await rememberVaultPath(filePath), warning: warnings.join(' ') || undefined }
  } catch {
    openVaultRecord = { path: filePath, fingerprint: fingerprint(serializedVault) }
    warnings.push('The database was created, but Latch could not remember its location.')
    return { ok: true, name: path.basename(filePath), warning: warnings.join(' ') }
  }
})

ipcMain.handle('key-file:save', async (event, keyFileData) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (!(keyFileData instanceof Uint8Array) || keyFileData.byteLength === 0 || keyFileData.byteLength > maxKeyFileBytes) {
    return { ok: false, error: 'The key file data is invalid.' }
  }

  const result = await dialog.showSaveDialog(BrowserWindow.fromWebContents(event.sender), {
    title: 'Save key file',
    defaultPath: 'Latch.key',
    buttonLabel: 'Save key file',
    filters: [{ name: 'KeePass key file', extensions: ['key', 'keyx'] }],
  })
  if (result.canceled || !result.filePath) return { ok: false, cancelled: true }
  const extension = path.extname(result.filePath).toLowerCase()
  const filePath = extension === '.key' || extension === '.keyx' ? result.filePath : `${result.filePath}.key`
  try {
    await writeAtomically(filePath, Buffer.from(keyFileData), 0o600)
    return { ok: true, name: path.basename(filePath) }
  } catch {
    return { ok: false, error: 'The key file could not be saved at the selected location.' }
  }
})

ipcMain.handle('vault:save-last', async (event, serializedVault) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (!(serializedVault instanceof Uint8Array) || serializedVault.byteLength === 0 || serializedVault.byteLength > maxVaultBytes) {
    return { ok: false, error: 'The updated vault data is invalid.' }
  }

  const saved = openVaultRecord
  if (!saved?.path || !saved.fingerprint) {
    return { ok: false, error: 'No verified vault file location is available for saving. Reopen the vault and try again.' }
  }

  const filePath = saved.path
  try {
    const stat = await fs.stat(filePath)
    if (!stat.isFile() || stat.size > maxVaultBytes) {
      return { ok: false, error: 'The vault file on disk is invalid or too large.' }
    }
    const original = await fs.readFile(filePath)
    if (fingerprint(original) !== saved.fingerprint) {
      return { ok: false, error: 'This vault changed on disk after it was opened. Reopen it before saving to avoid overwriting newer changes.' }
    }

    await writeAtomically(filePath, Buffer.from(serializedVault), (stat.mode & 0o777) || 0o600)
    const nextFingerprint = fingerprint(serializedVault)
    openVaultRecord = { path: filePath, fingerprint: nextFingerprint }

    try {
      await writeLastVaultRecord(filePath, nextFingerprint)
    } catch {
      // The vault save succeeded; a later open will refresh the remembered fingerprint.
    }
    return { ok: true }
  } catch {
    return { ok: false, error: 'The vault could not be saved. The original file was left unchanged.' }
  }
})

ipcMain.handle('vault:check-current', async (event) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  const saved = openVaultRecord
  if (!saved?.path || !saved.fingerprint) {
    return { ok: false, error: 'No verified database file location is available. Reopen the vault and try again.' }
  }
  try {
    const stat = await fs.stat(saved.path)
    if (!stat.isFile() || stat.size > maxVaultBytes) {
      return { ok: false, error: 'The database file on disk is invalid or too large.' }
    }
    const current = await fs.readFile(saved.path)
    if (fingerprint(current) !== saved.fingerprint) {
      return { ok: false, error: 'This database changed on disk after it was opened. Reopen it before changing credentials.' }
    }
    return { ok: true }
  } catch {
    return { ok: false, error: 'The database file could not be read from disk.' }
  }
})

ipcMain.handle('vault:save-credentials', async (event, serializedVault, slot) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (!(serializedVault instanceof Uint8Array) || serializedVault.byteLength === 0 || serializedVault.byteLength > maxVaultBytes) {
    return { ok: false, error: 'The updated database data is invalid.' }
  }
  if (slot !== '1' && slot !== '2') return { ok: false, error: 'Invalid YubiKey slot.' }

  const saved = openVaultRecord
  if (!saved?.path || !saved.fingerprint) {
    return { ok: false, error: 'No verified database file location is available for saving. Reopen the vault and try again.' }
  }

  const filePath = saved.path
  let backupPath = ''
  let backupName = ''
  try {
    const stat = await fs.stat(filePath)
    if (!stat.isFile() || stat.size > maxVaultBytes) {
      return { ok: false, error: 'The database file on disk is invalid or too large.' }
    }
    const original = await fs.readFile(filePath)
    if (fingerprint(original) !== saved.fingerprint) {
      return { ok: false, error: 'This database changed on disk after it was opened. Reopen it before changing credentials.' }
    }

    const parsedPath = path.parse(filePath)
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-')
    backupPath = path.join(parsedPath.dir, `${parsedPath.name}.backup-${timestamp}-${randomUUID()}${parsedPath.ext}`)
    await fs.copyFile(filePath, backupPath)
    backupName = path.basename(backupPath)
    await writeAtomically(filePath, Buffer.from(serializedVault), (stat.mode & 0o777) || 0o600)

    const nextFingerprint = fingerprint(serializedVault)
    openVaultRecord = { path: filePath, fingerprint: nextFingerprint }

    const warnings = []
    try {
      await clearQuickUnlockCredential()
    } catch {
      warnings.push('Quick unlock could not be cleared.')
    }
    try {
      const preferences = await readPreferences()
      await writeAtomically(
        preferencesPath(),
        JSON.stringify({ ...preferences, quickUnlockEnabled: false, yubiKeySlot: slot }),
        0o600,
      )
    } catch {
      warnings.push('The database was updated, but quick unlock and the remembered YubiKey slot could not be updated in Settings.')
    }
    try {
      await writeLastVaultRecord(filePath, nextFingerprint)
    } catch {
      warnings.push('The database was updated, but Latch could not refresh its remembered fingerprint.')
    }
    return { ok: true, backupName, warning: warnings.join(' ') || undefined }
  } catch {
    return {
      ok: false,
      error: backupName
        ? `Could not update database credentials. A backup was created at ${backupName}.`
        : 'Could not create a backup, so database credentials were not changed.',
    }
  }
})

app.whenReady().then(() => {
  setStartupPhase('app-ready')
  registerAppProtocol()
  setStartupPhase('protocol-registered')
  Menu.setApplicationMenu(null)
  createWindow()
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
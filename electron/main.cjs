const { app, BrowserWindow, clipboard, dialog, ipcMain, Menu, safeStorage } = require('electron')
const { execFile } = require('node:child_process')
const { createHash, randomUUID, timingSafeEqual } = require('node:crypto')
const fs = require('node:fs/promises')
const { promisify } = require('node:util')
const path = require('node:path')

const execFileAsync = promisify(execFile)
const isDevelopment = process.argv.includes('--dev')
let clipboardClearTimer = null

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
    } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') continue
      throw error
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
  return isDevelopment
    ? event.senderFrame.url.startsWith('http://127.0.0.1:5173/')
    : event.senderFrame.url.startsWith('file://')
}

ipcMain.handle('clipboard:copy', async (event, text, clearAfterSeconds) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (typeof text !== 'string') return { ok: false, error: 'Clipboard value must be text.' }
  if (![0, 5, 10, 15, 30, 60].includes(clearAfterSeconds)) {
    return { ok: false, error: 'Invalid clipboard timer setting.' }
  }

  if (clipboardClearTimer) clearTimeout(clipboardClearTimer)
  clipboard.writeText(text)
  if (clearAfterSeconds > 0) {
    clipboardClearTimer = setTimeout(() => {
      if (clipboard.readText() === text) clipboard.clear()
      clipboardClearTimer = null
    }, clearAfterSeconds * 1000)
  } else {
    clipboardClearTimer = null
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
  const encrypted = await safeStorage.encryptStringAsync(password)
  const temporaryPath = `${quickUnlockPath()}.tmp`
  await fs.writeFile(temporaryPath, encrypted, { mode: 0o600 })
  await fs.rename(temporaryPath, quickUnlockPath())
}

async function getRememberedVaultPath() {
  try {
    const saved = JSON.parse(await fs.readFile(path.join(app.getPath('userData'), 'last-vault.json'), 'utf8'))
    return typeof saved.path === 'string' && path.extname(saved.path).toLowerCase() === '.kdbx'
      ? saved.path
      : null
  } catch {
    return null
  }
}

async function getRememberedVaultRecord() {
  try {
    const saved = JSON.parse(await fs.readFile(path.join(app.getPath('userData'), 'last-vault.json'), 'utf8'))
    return typeof saved.path === 'string' && path.extname(saved.path).toLowerCase() === '.kdbx'
      ? saved
      : null
  } catch {
    return null
  }
}

async function rememberVaultPath(filePath) {
  if (typeof filePath !== 'string' || path.extname(filePath).toLowerCase() !== '.kdbx') {
    throw new Error('Choose a KDBX file.')
  }
  const stat = await fs.stat(filePath)
  if (!stat.isFile()) throw new Error('The selected vault is not a file.')
  const contents = await fs.readFile(filePath)
  const settingsPath = path.join(app.getPath('userData'), 'last-vault.json')
  await fs.writeFile(settingsPath, JSON.stringify({ path: filePath, fingerprint: fingerprint(contents) }), { mode: 0o600 })
  return path.basename(filePath)
}

async function writeAtomically(filePath, data) {
  const temporaryPath = path.join(path.dirname(filePath), `.${path.basename(filePath)}.latch-${process.pid}-${randomUUID()}.tmp`)
  let temporaryFile
  try {
    temporaryFile = await fs.open(temporaryPath, 'wx', 0o600)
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

  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  window.webContents.on('will-navigate', (event) => event.preventDefault())

  if (isDevelopment) {
    window.loadURL('http://127.0.0.1:5173')
  } else {
    window.loadFile(path.join(__dirname, '..', 'dist', 'index.html'))
  }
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
    await fs.writeFile(preferencesPath(), JSON.stringify(preferences), { mode: 0o600 })
    if (!preferences.quickUnlockEnabled) await fs.rm(quickUnlockPath(), { force: true })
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
    const expected = createHash('sha256').update(Array.from(decrypted.result).slice(-3).join('')).digest()
    const received = createHash('sha256').update(lastThree).digest()
    if (!timingSafeEqual(expected, received)) {
      return { ok: false, error: 'Those characters did not match. Use the full master password if you cannot quick unlock.' }
    }
    if (decrypted.shouldReEncrypt) {
      const updated = await safeStorage.encryptStringAsync(decrypted.result)
      await fs.writeFile(quickUnlockPath(), updated, { mode: 0o600 })
    }
    return { ok: true, password: decrypted.result }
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
    return { ok: false, error: 'Could not remember this vault location.' }
  }
})

ipcMain.handle('vault:open-last', async (event) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  const filePath = await getRememberedVaultPath()
  if (!filePath) return { ok: false, error: 'No recent vault is available.' }
  try {
    const contents = await fs.readFile(filePath)
    await fs.writeFile(
      path.join(app.getPath('userData'), 'last-vault.json'),
      JSON.stringify({ path: filePath, fingerprint: fingerprint(contents) }),
      { mode: 0o600 },
    )
    return { ok: true, name: path.basename(filePath), data: Uint8Array.from(contents) }
  } catch {
    return { ok: false, error: 'The recent vault could not be found. Browse to it again.' }
  }
})

ipcMain.handle('vault:create', async (event, name, serializedVault, slot) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (typeof name !== 'string' || !name.trim()) return { ok: false, error: 'Enter a database name.' }
  if (!(serializedVault instanceof Uint8Array) || serializedVault.byteLength === 0) {
    return { ok: false, error: 'The new database data is invalid.' }
  }
  if (slot !== '1' && slot !== '2') return { ok: false, error: 'Invalid YubiKey slot.' }

  const result = await dialog.showSaveDialog(BrowserWindow.fromWebContents(event.sender), {
    title: 'Create KeePass database',
    defaultPath: `${path.basename(name.trim())}.kdbx`,
    buttonLabel: 'Create database',
    filters: [{ name: 'KeePass database', extensions: ['kdbx'] }],
  })
  if (result.canceled || !result.filePath) return { ok: false, cancelled: true }
  const filePath = path.extname(result.filePath) ? result.filePath : `${result.filePath}.kdbx`
  if (path.extname(filePath).toLowerCase() !== '.kdbx') {
    return { ok: false, error: 'Save the database with a .kdbx extension.' }
  }

  try {
    await writeAtomically(filePath, Buffer.from(serializedVault))
  } catch {
    return { ok: false, error: 'The database could not be created at the selected location.' }
  }
  const warnings = []
  try {
    await fs.rm(quickUnlockPath(), { force: true })
  } catch {
    warnings.push('The saved quick-unlock credential could not be cleared.')
  }
  try {
    const preferences = await readPreferences()
    await fs.writeFile(
      preferencesPath(),
      JSON.stringify({ ...preferences, quickUnlockEnabled: false, yubiKeySlot: slot }),
      { mode: 0o600 },
    )
  } catch {
    warnings.push('Latch could not update the remembered YubiKey slot.')
  }
  try {
    return { ok: true, name: await rememberVaultPath(filePath), warning: warnings.join(' ') || undefined }
  } catch {
    warnings.push('The database was created, but Latch could not remember its location.')
    return { ok: true, name: path.basename(filePath), warning: warnings.join(' ') }
  }
})

ipcMain.handle('key-file:save', async (event, keyFileData) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (!(keyFileData instanceof Uint8Array) || keyFileData.byteLength === 0 || keyFileData.byteLength > 1024 * 1024) {
    return { ok: false, error: 'The key file data is invalid.' }
  }

  const result = await dialog.showSaveDialog(BrowserWindow.fromWebContents(event.sender), {
    title: 'Save key file',
    defaultPath: 'Latch.key',
    buttonLabel: 'Save key file',
    filters: [{ name: 'KeePass key file', extensions: ['key', 'keyx'] }],
  })
  if (result.canceled || !result.filePath) return { ok: false, cancelled: true }
  try {
    await writeAtomically(result.filePath, Buffer.from(keyFileData))
    return { ok: true, name: path.basename(result.filePath) }
  } catch {
    return { ok: false, error: 'The key file could not be saved at the selected location.' }
  }
})

ipcMain.handle('vault:save-last', async (event, serializedVault) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (!(serializedVault instanceof Uint8Array) || serializedVault.byteLength === 0) {
    return { ok: false, error: 'The updated vault data is invalid.' }
  }

  const saved = await getRememberedVaultRecord()
  if (!saved) return { ok: false, error: 'No vault file location is available for saving.' }

  const filePath = saved.path
  const temporaryPath = path.join(path.dirname(filePath), `.${path.basename(filePath)}.latch-${process.pid}-${Date.now()}.tmp`)
  let temporaryFile

  try {
    const original = await fs.readFile(filePath)
    if (saved.fingerprint && fingerprint(original) !== saved.fingerprint) {
      return { ok: false, error: 'This vault changed on disk after it was opened. Reopen it before saving to avoid overwriting newer changes.' }
    }

    const stat = await fs.stat(filePath)
    temporaryFile = await fs.open(temporaryPath, 'wx', stat.mode & 0o777)
    await temporaryFile.writeFile(Buffer.from(serializedVault))
    await temporaryFile.sync()
    await temporaryFile.close()
    temporaryFile = null
    await fs.rename(temporaryPath, filePath)

    try {
      await fs.writeFile(
        path.join(app.getPath('userData'), 'last-vault.json'),
        JSON.stringify({ path: filePath, fingerprint: fingerprint(serializedVault) }),
        { mode: 0o600 },
      )
    } catch {
      // The vault save succeeded; a later open will refresh the remembered fingerprint.
    }
    return { ok: true }
  } catch {
    if (temporaryFile) await temporaryFile.close().catch(() => {})
    await fs.rm(temporaryPath, { force: true }).catch(() => {})
    return { ok: false, error: 'The vault could not be saved. The original file was left unchanged.' }
  }
})

ipcMain.handle('vault:save-credentials', async (event, serializedVault, slot) => {
  if (!isTrustedSender(event)) throw new Error('Untrusted application context.')
  if (!(serializedVault instanceof Uint8Array) || serializedVault.byteLength === 0) {
    return { ok: false, error: 'The updated database data is invalid.' }
  }
  if (slot !== '1' && slot !== '2') return { ok: false, error: 'Invalid YubiKey slot.' }

  const saved = await getRememberedVaultRecord()
  if (!saved) return { ok: false, error: 'No database file location is available for saving.' }

  const filePath = saved.path
  let backupPath = ''
  let backupName = ''
  try {
    const original = await fs.readFile(filePath)
    if (saved.fingerprint && fingerprint(original) !== saved.fingerprint) {
      return { ok: false, error: 'This database changed on disk after it was opened. Reopen it before changing credentials.' }
    }

    const parsedPath = path.parse(filePath)
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-')
    backupPath = path.join(parsedPath.dir, `${parsedPath.name}.backup-${timestamp}-${randomUUID()}${parsedPath.ext}`)
    await fs.copyFile(filePath, backupPath)
    backupName = path.basename(backupPath)
    await writeAtomically(filePath, Buffer.from(serializedVault))

    const warnings = []
    try {
      await fs.rm(quickUnlockPath(), { force: true })
    } catch {
      warnings.push('Quick unlock could not be cleared.')
    }
    try {
      const preferences = await readPreferences()
      await fs.writeFile(
        preferencesPath(),
        JSON.stringify({ ...preferences, quickUnlockEnabled: false, yubiKeySlot: slot }),
        { mode: 0o600 },
      )
    } catch {
      warnings.push('The database was updated, but quick unlock and the remembered YubiKey slot could not be updated in Settings.')
    }
    try {
      await fs.writeFile(
        path.join(app.getPath('userData'), 'last-vault.json'),
        JSON.stringify({ path: filePath, fingerprint: fingerprint(serializedVault) }),
        { mode: 0o600 },
      )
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
  Menu.setApplicationMenu(null)
  createWindow()
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
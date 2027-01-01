const { contextBridge, ipcRenderer, webUtils } = require('electron')

contextBridge.exposeInMainWorld('vaultBridge', {
  copyToClipboard: (text, clearAfterSeconds) => ipcRenderer.invoke('clipboard:copy', text, clearAfterSeconds),
  yubiKeyChallenge: (challengeHex, slot) => ipcRenderer.invoke('yubikey:challenge', challengeHex, slot),
  getLastVaultName: () => ipcRenderer.invoke('vault:get-last-name'),
  rememberLastVault: (file) => ipcRenderer.invoke('vault:remember-last', webUtils.getPathForFile(file)),
  openLastVault: () => ipcRenderer.invoke('vault:open-last'),
  createVault: (name, data, slot) => ipcRenderer.invoke('vault:create', name, data, slot),
  saveKeyFile: (data) => ipcRenderer.invoke('key-file:save', data),
  saveLastVault: (data) => ipcRenderer.invoke('vault:save-last', data),
  checkCurrentVault: () => ipcRenderer.invoke('vault:check-current'),
  saveVaultCredentials: (data, slot) => ipcRenderer.invoke('vault:save-credentials', data, slot),
  getSettings: () => ipcRenderer.invoke('settings:get'),
  saveSettings: (settings) => ipcRenderer.invoke('settings:save', settings),
  storeQuickUnlockPassword: (password) => ipcRenderer.invoke('quick-unlock:store-password', password),
  clearQuickUnlock: () => ipcRenderer.invoke('quick-unlock:clear'),
  verifyQuickUnlock: (lastThree) => ipcRenderer.invoke('quick-unlock:verify', lastThree),
})
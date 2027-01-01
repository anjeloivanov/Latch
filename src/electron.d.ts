export {}

type VaultSettings = {
  credentialClipboardSeconds: number
  totpClipboardSeconds: number
  quickUnlockEnabled: boolean
  quickUnlockAvailable: boolean
  yubiKeySlot: '1' | '2'
}

declare global {
  interface Window {
    vaultBridge?: {
      copyToClipboard(text: string, clearAfterSeconds: number): Promise<{ ok: true } | { ok: false; error: string }>
      yubiKeyChallenge(challengeHex: string, slot: '1' | '2'):
        Promise<{ ok: true; response: string } | { ok: false; error: string }>
      getLastVaultName(): Promise<string | null>
      rememberLastVault(file: File): Promise<{ ok: true; name: string } | { ok: false; error: string }>
      openLastVault(): Promise<
        | { ok: true; name: string; data: Uint8Array }
        | { ok: false; error: string }
      >
      createVault(name: string, data: Uint8Array, slot: '1' | '2'): Promise<
        | { ok: true; name: string; warning?: string }
        | { ok: false; cancelled?: boolean; error?: string }
      >
      saveKeyFile(data: Uint8Array): Promise<
        | { ok: true; name: string }
        | { ok: false; cancelled?: boolean; error?: string }
      >
      saveLastVault(data: Uint8Array): Promise<{ ok: true } | { ok: false; error: string }>
      checkCurrentVault(): Promise<{ ok: true } | { ok: false; error: string }>
      saveVaultCredentials(data: Uint8Array, slot: '1' | '2'): Promise<
        | { ok: true; backupName: string; warning?: string }
        | { ok: false; error: string }
      >
      getSettings(): Promise<VaultSettings>
      saveSettings(settings: Omit<VaultSettings, 'quickUnlockAvailable'>): Promise<
        | { ok: true; preferences: VaultSettings }
        | { ok: false; error: string }
      >
      storeQuickUnlockPassword(password: string): Promise<{ ok: true } | { ok: false; error: string }>
      clearQuickUnlock(): Promise<{ ok: true } | { ok: false; error: string }>
      verifyQuickUnlock(lastThree: string): Promise<
        | { ok: true; password: string }
        | { ok: false; error: string }
      >
    }
  }
}
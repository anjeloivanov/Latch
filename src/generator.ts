export const passphraseWords = `amber anchor apple arch arrow artist atlas autumn
bamboo banner beach berry bicycle birch bird blossom
blue book breeze bridge brook bronze bucket cabin
cactus candle canyon captain carpet castle cedar cello
chalk cherry chestnut circle citrus cloud clover coast
copper coral cotton crane creek crystal daisy dawn
delta desert diamond dinner dolphin dragon drift eagle
earth echo elm ember emerald engine evening falcon
family fern field finch flame forest fossil fountain
garden garlic gentle glacier globe gold granite guitar
harbor harmony harvest hazel heart honey horizon hotel
island ivory jacket jasmine journey kettle ladder lantern
lavender lemon library lilac linen lizard maple meadow
memory midnight mint mirror monarch mountain music navy
ocean olive orange orchid otter paper pebble pepper
phoenix piano pine planet plum pocket pond pottery`.split(/\s+/)

function randomBelow(limit: number) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 256) {
    throw new RangeError('Random selection limit must be between 1 and 256.')
  }
  const cutoff = 256 - 256 % limit
  const byte = new Uint8Array(1)
  do {
    crypto.getRandomValues(byte)
  } while (byte[0] >= cutoff)
  return byte[0] % limit
}

export function generateSecurePassword(length: number, alphabet: string) {
  if (length < 1 || alphabet.length < 1) throw new Error('Password length and character set must not be empty.')
  return Array.from({ length }, () => alphabet[randomBelow(alphabet.length)]).join('')
}

export function generatePassphrase(wordCount: number) {
  if (!Number.isInteger(wordCount) || wordCount < 1) throw new Error('Passphrase must contain at least one word.')
  return Array.from({ length: wordCount }, () => passphraseWords[randomBelow(passphraseWords.length)]).join(' ')
}

export function estimateEntropyBits(length: number, choices: number) {
  if (!Number.isFinite(length) || !Number.isFinite(choices) || length < 0 || choices < 1) return 0
  return Math.floor(length * Math.log2(choices))
}

export function describeEntropyQuality(bits: number) {
  if (bits < 40) return 'Weak'
  if (bits < 60) return 'Fair'
  if (bits < 80) return 'Good'
  if (bits < 100) return 'Strong'
  return 'Excellent'
}

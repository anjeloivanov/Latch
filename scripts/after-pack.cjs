const fs = require('node:fs/promises')
const path = require('node:path')

module.exports = async function afterPack(context) {
  if (context.electronPlatformName !== 'win32') return

  const optionalRuntimeFiles = [
    'dxcompiler.dll',
    'electron_wer.dll',
    'ffmpeg.dll',
    'vk_swiftshader.dll',
    'vk_swiftshader_icd.json',
    'vulkan-1.dll',
  ]

  await Promise.all(
    optionalRuntimeFiles.map((file) => fs.rm(path.join(context.appOutDir, file), { force: true })),
  )
}

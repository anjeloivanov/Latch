const { execFileSync } = require('node:child_process')
const fs = require('node:fs/promises')
const os = require('node:os')
const path = require('node:path')

const projectRoot = path.resolve(__dirname, '..')
async function packageMsi() {
  const buildDirectory = await fs.mkdtemp(path.join(os.tmpdir(), 'latch-msi-'))
  try {
    execFileSync(
      process.execPath,
      [
        path.join(projectRoot, 'node_modules', 'electron-builder', 'cli.js'),
        '--win',
        'msi',
        `--config.directories.output=${buildDirectory}`,
      ],
      { cwd: projectRoot, stdio: 'inherit' },
    )

    const installers = (await fs.readdir(buildDirectory)).filter((name) => name.toLowerCase().endsWith('.msi'))
    if (installers.length !== 1) {
      throw new Error(`Expected one MSI installer, found ${installers.length}.`)
    }

    const releaseDirectory = path.join(projectRoot, 'release')
    const installerPath = path.join(releaseDirectory, installers[0])
    await fs.mkdir(releaseDirectory, { recursive: true })
    await fs.copyFile(path.join(buildDirectory, installers[0]), installerPath)
    console.log(`Created ${installerPath}`)
  } finally {
    await fs.rm(buildDirectory, { recursive: true, force: true })
  }
}

packageMsi().catch((error) => {
  console.error(error)
  process.exitCode = 1
})

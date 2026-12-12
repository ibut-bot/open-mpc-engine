// Makes `@vultisig/mpc-types` resolvable from this package by linking the SDK
// checkout that sits next to this repository (../../../vultisig-sdk). Needed
// only to run the built `register` entry from this folder; an application
// installs `@vultisig/mpc-types` as a normal dependency instead.
import { existsSync, mkdirSync, symlinkSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const target = resolve(here, '../../../../vultisig-sdk/packages/mpc-types')
const link = resolve(here, '../node_modules/@vultisig/mpc-types')
if (!existsSync(target)) throw new Error(`SDK checkout not found at ${target}`)
if (!existsSync(link)) {
  mkdirSync(dirname(link), { recursive: true })
  symlinkSync(target, link, 'dir')
  console.log(`linked ${link} -> ${target}`)
}

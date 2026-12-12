// Reading a device's exported vault file (.vult).
//
// `loadVaultShare` and `decompress` are adapted from the Vultisig SDK,
// packages/core/mpc/keysign/cosigner.ts (MIT, © Vultisig; see ../../THIRD_PARTY.md).
import { readFile } from 'node:fs/promises'

import { fromBinary } from '@bufbuild/protobuf'
import { getSevenZip } from '@vultisig/core-mpc/compression/getSevenZip'
import { fromCommVault } from '@vultisig/core-mpc/types/utils/commVault'
import { VaultSchema } from '@vultisig/core-mpc/types/vultisig/vault/v1/vault_pb'
import { vaultContainerFromString } from '@vultisig/core-mpc/vault/utils/vaultContainerFromString'
import { fromBase64 } from '@vultisig/lib-utils/fromBase64'

/** Parses an unencrypted .vult file into the SDK's core vault structure. */
export const loadVaultShare = async (path: string) => {
  const raw = await readFile(path, 'utf8')
  const container = vaultContainerFromString(raw.trim())
  if (container.isEncrypted) throw new Error('the demo writes unencrypted vault files; this one is encrypted')
  return fromCommVault(fromBinary(VaultSchema, fromBase64(container.vault)))
}

/** Decompresses the LZMA/XZ base64 data of a pairing QR code. */
export const decompress = async (base64: string): Promise<Uint8Array> => {
  const sevenZip = await getSevenZip()
  sevenZip.FS.writeFile('data.xz', Buffer.from(base64, 'base64'))
  sevenZip.callMain(['x', 'data.xz', '-y'])
  return sevenZip.FS.readFile('data')
}

/** What a stored key share looks like from outside: size and format marker. */
export const describeKeyShare = (base64: string) => {
  const bytes = Buffer.from(base64, 'base64')
  return { bytes: bytes.length, magic: bytes.subarray(0, 4).toString('latin1') }
}

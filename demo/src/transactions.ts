// The three transactions of the demo, built without any network access.
//
// A wallet normally asks the chain for the account's nonce, fees, unspent
// outputs or a recent block hash. Here those values are fixed, so the
// transactions are well-formed and correctly signed but spend nothing that
// exists. They are never broadcast. Each one sends from the vault to itself.
import { create } from '@bufbuild/protobuf'
import type { WalletCore } from '@trustwallet/wallet-core'
import { Chain } from '@vultisig/core-chain/Chain'
import { chainFeeCoin } from '@vultisig/core-chain/coin/chainFeeCoin'
import { getPublicKey } from '@vultisig/core-chain/publicKey/getPublicKey'
import { toCommCoin } from '@vultisig/core-mpc/types/utils/commCoin'
import {
  EthereumSpecificSchema,
  SolanaSpecificSchema,
  UTXOSpecificSchema,
} from '@vultisig/core-mpc/types/vultisig/keysign/v1/blockchain_specific_pb'
import {
  type KeysignPayload,
  KeysignPayloadSchema,
} from '@vultisig/core-mpc/types/vultisig/keysign/v1/keysign_message_pb'
import { UtxoInfoSchema } from '@vultisig/core-mpc/types/vultisig/keysign/v1/utxo_info_pb'

export type DemoTx = 'eth' | 'btc' | 'sol'

export const demoChain: Record<DemoTx, Chain> = { eth: Chain.Ethereum, btc: Chain.Bitcoin, sol: Chain.Solana }

/** Fixed stand-ins for what a wallet would fetch from the chain. Also used by verify.mjs. */
export const demoFacts = {
  eth: { amountWei: '1000000000000000', nonce: 7n, gasLimit: '21000', maxFeePerGasWei: '30000000000', priorityFeeWei: '1500000000' },
  btc: {
    amountSats: '40000',
    byteFee: '5',
    // an unspent output that does not exist: 100 000 sats at index 1 of an all-0x11 transaction id
    utxo: { hash: '11'.repeat(32), index: 1, amountSats: 100000n },
  },
  sol: {
    amountLamports: '2000000',
    // the "recent block hash" is 32 bytes of 0x07: not a real block
    recentBlockHashByte: 7,
    priorityFee: '1000000',
  },
} as const

type VaultIdentity = {
  publicKeys: { ecdsa: string; eddsa: string }
  hexChainCode: string
  localPartyId: string
  libType: string
}

export const buildDemoTransaction = (
  kind: DemoTx,
  vault: VaultIdentity,
  address: string,
  walletCore: WalletCore
): KeysignPayload => {
  const chain = demoChain[kind]
  const publicKey = getPublicKey({ chain, walletCore, hexChainCode: vault.hexChainCode, publicKeys: vault.publicKeys })
  const coin = toCommCoin({
    chain,
    address,
    ...chainFeeCoin[chain],
    hexPublicKey: Buffer.from(publicKey.data()).toString('hex'),
  })
  const common = {
    coin,
    toAddress: address,
    vaultPublicKeyEcdsa: vault.publicKeys.ecdsa,
    vaultLocalPartyId: vault.localPartyId,
    libType: vault.libType,
  }
  if (kind === 'eth') {
    const f = demoFacts.eth
    return create(KeysignPayloadSchema, {
      ...common,
      toAmount: f.amountWei,
      blockchainSpecific: {
        case: 'ethereumSpecific',
        value: create(EthereumSpecificSchema, {
          maxFeePerGasWei: f.maxFeePerGasWei,
          priorityFee: f.priorityFeeWei,
          nonce: f.nonce,
          gasLimit: f.gasLimit,
        }),
      },
    })
  }
  if (kind === 'btc') {
    const f = demoFacts.btc
    return create(KeysignPayloadSchema, {
      ...common,
      toAmount: f.amountSats,
      blockchainSpecific: {
        case: 'utxoSpecific',
        value: create(UTXOSpecificSchema, { byteFee: f.byteFee, sendMaxAmount: false }),
      },
      utxoInfo: [create(UtxoInfoSchema, { hash: f.utxo.hash, amount: f.utxo.amountSats, index: f.utxo.index })],
    })
  }
  const f = demoFacts.sol
  return create(KeysignPayloadSchema, {
    ...common,
    toAmount: f.amountLamports,
    blockchainSpecific: {
      case: 'solanaSpecific',
      value: create(SolanaSpecificSchema, {
        recentBlockHash: walletCore.Base58.encodeNoCheck(new Uint8Array(32).fill(f.recentBlockHashByte)),
        priorityFee: f.priorityFee,
      }),
    },
  })
}

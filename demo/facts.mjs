// The fixed values of the demo's three transactions, for the verifier.
// Must match src/transactions.ts (`demoFacts`).
export const demoFacts = {
  eth: { amountWei: '1000000000000000', nonce: 7 },
  btc: { amountSats: '40000', utxo: { hash: '11'.repeat(32), index: 1, amountSats: 100000 } },
  sol: { amountLamports: '2000000' },
}

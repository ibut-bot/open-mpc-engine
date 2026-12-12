// Stands in for @vultisig/lib-dkls and @vultisig/lib-schnorr (Silence Labs, SLL
// license) in the demo. Loading it is an error: the demo must not use them.
throw new Error(
  'open-mpc-engine demo: a Silence Labs library (@vultisig/lib-dkls or @vultisig/lib-schnorr) was loaded. ' +
    'The demo replaces both by this module to prove that they are not used.'
)

export {}

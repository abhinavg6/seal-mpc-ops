"""BLS12-381 placeholder public keys for on-chain register / propose.

The upstream `seal_committee` Move package validates that:

  - `register`'s `enc_pk`     parses as a G1 point  (sui::bls12381::g1_from_bytes)
  - `register`'s `signing_pk` parses as a G2 point  (sui::bls12381::g2_from_bytes)
  - `propose`'s  `pk`         parses as a G2 point  (seal::key_server uses g2_from_bytes)
  - `propose`'s  `partial_pks[i]` each parse as G2 points

Our prototype off-chain DKG is toy Shamir + Joint-Feldman over a 256-bit prime
field -- it produces arbitrary share material, not real BLS keypairs. To still
exercise the upstream on-chain flow, we submit the *standard* BLS12-381 G1 and
G2 generator points as placeholder pks. They pass on-curve and subgroup checks
trivially because every group generator is in its own prime-order subgroup.

The cryptographic content is decorative: every member submits the same
generator, so the on-chain pks aren't bound to per-member secret shares.
Real Seal `seal-committee-cli` generates unique per-member BLS keypairs as
part of the DKG. Closing that gap means implementing Pedersen DKG over
BLS12-381 (e.g. via py_ecc or blst-python) -- out of scope for this prototype.
"""

# Standard BLS12-381 G1 generator, ZCash-style compressed encoding (48 bytes).
G1_GENERATOR_HEX = (
    "97f1d3a73197d7942695638c4fa9ac0f"
    "c3688c4f9774b905a14e3a3f171bac58"
    "6c55e83ff97a1aeffb3af00adb22c6bb"
)

# Standard BLS12-381 G2 generator, ZCash-style compressed encoding (96 bytes).
G2_GENERATOR_HEX = (
    "93e02b6052719f607dacd3a088274f65"
    "596bd0d09920b61ab5da61bbdc7f5049"
    "334cf11213945d57e5ac7d055d042b7e"
    "024aa2b2f08f0a91260805272dc51051"
    "c6e47ad4fa403b02b4510b647ae3d177"
    "0bac0326a805bbefd48056c8c121bdb8"
)


def enc_pk() -> str:
    """G1 generator hex (with 0x prefix) -- used as `register`'s enc_pk."""
    return "0x" + G1_GENERATOR_HEX


def signing_pk() -> str:
    """G2 generator hex -- used as `register`'s signing_pk."""
    return "0x" + G2_GENERATOR_HEX


def partial_pk() -> str:
    """G2 generator hex -- used as each element of `propose`'s partial_pks."""
    return "0x" + G2_GENERATOR_HEX


def committee_pk() -> str:
    """G2 generator hex -- used as `propose`'s pk."""
    return "0x" + G2_GENERATOR_HEX

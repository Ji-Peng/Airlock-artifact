"""Structure-exact ML-KEM algebraic model and attack simulations."""

from .attacks import (
    ATTACK_REGISTRY,
    AttackResult,
    attack_input_substitution,
    attack_kpke_oracle,
    attack_reenc_shift,
    attack_rollback,
    attack_split_binding,
    attack_validity_flip,
    attack_w_shift,
)
from .mlkem import MLKEM, N, PARAMS, Q, verify_honest_decaps

__all__ = [
    "ATTACK_REGISTRY",
    "AttackResult",
    "MLKEM",
    "N",
    "PARAMS",
    "Q",
    "attack_input_substitution",
    "attack_kpke_oracle",
    "attack_reenc_shift",
    "attack_rollback",
    "attack_split_binding",
    "attack_validity_flip",
    "attack_w_shift",
    "verify_honest_decaps",
]

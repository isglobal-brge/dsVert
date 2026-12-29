# Published parameter rule

The selected reference is the [Homomorphic Encryption Security Standard,
21 November 2018](https://homomorphicencryption.org/wp-content/uploads/2018/11/HomomorphicEncryptionStandardv1.1.pdf),
128-bit classical table, uniform dense ternary secrets and discrete Gaussian
errors with sigma 3.2. The allowed dimensions and maximum log2(QP) are:

| N | Maximum log2(QP) |
| ---: | ---: |
| 8192 | 218 |
| 16384 | 438 |
| 32768 | 881 |

The native core checks the **actual integer product** of all Q and P primes.
It also requires independent dense ternary sampling (nonzero probability 2/3,
no fixed Hamming weight), Lattigo's default sigma 3.2 and support bound 19.2.
The constructor, key owner and evaluator all enforce the rule. A published
table check is not a new hardness assessment.

The existing two-owner cross sum has N=8192, four nominal 50-bit Q primes and
no P primes. It fits the table and uses the smallest listed N. Its independent
plaintext CRT lanes are selected by signed-integer capacity and the existing
functional noise/flooding inequality. They do not enlarge QP. The exact
moduli, QP size, secret/error distribution and table identifier are carried
in every native public profile and bound into the authenticated model plan.

The separate-key chain must additionally select a profile from its complete
operation/noise/flooding budget. The table does not supply that budget, or
approve the scratch prototype's depth heuristic. Do not equate compliance
with this table to approval of flooding, check lanes, release authorization
or the chain composition. All remain on the outside cryptographer's list.

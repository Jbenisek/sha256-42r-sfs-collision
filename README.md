# A semi-free-start collision for 42-round SHA-256 (and a 41-round pair)

Trail (schedule differences): 42 rounds - non-zero on 15 expanded words W[5..18], W[27] and W[42] onward, zero on W[0..4], W[19..26] and W[28..41]; 41 rounds - non-zero on W[4..17], W[26] and W[41] onward, zero on W[0..3], W[18..25] and W[27..40].

Jeremy Benisek (CyberAxe), Dariia Porechna, _geeknik_, zooko, Frosty40, privacymage, Plemonade, lamb.
Draft 3, 20 December 2026. Paper: `paper.pdf` (source `paper.tex`).

Two different 512-bit blocks and one common 256-bit chaining value that give the same output of the
SHA-256 compression function reduced to its first 42 rounds (unmodified FIPS 180-4 round function,
message schedule, constants and feed-forward). The 42-round pair collides at every round count from 28 through 42 (equal states after round 28, zero schedule difference on W[28..41]) and does not collide at 43; a 41-round pair found the day
before is included as a second witness. This is a result on the round-reduced compression function with a freely chosen chaining
value; it says nothing about full SHA-256. Previous published marks: 39 steps (Li et al., EUROCRYPT 2024,
ePrint 2024/349) and 40 rounds (AIMind, 16 December 2026).

## Verify (Python 3 standard library only)

```
python verify_sfs.py witnesses/witness_42r.json
python verify_sfs.py witnesses/witness_41r.json
```

The verifier derives the constants from the primes, checks itself against `hashlib` on `"abc"` and the
empty message, then runs the rounds on both blocks and prints `PASS`.

## Witnesses

```
rounds  42
CV      53e514ce493b66894f739e5c7cd8dea8afffaa0dd6507902f47cfbffb0c04c85
M1      cafaab95f06a6f4ccc554a8e5e7422bbfb5c4dcf5f628df018824fc681a89d061e3584d004a3c8443b733a9b4e843bae6386f4896e32691fb4de3856ff44a7cc
M2      cafaab95f06a6f4ccc554a8e5e7422bbfb5c4dcfb69d3009caff776e388dbbe3525d009c702cce483b223a9d4e043aaee38730896e30691f6162bec8d7a700ec
output  7de1c76100a2687ca27c259819cbdb9ba39c5bf63da80a4c81b1c8e375d02cdc   (both blocks)

rounds  41
CV      a08454273c3f373de9ff29bfc6f9009216317adcae51506ee40000126de0db77
M1      0de7d18d039780f56e7d461a488f57103386bd4418913cfd377ef351fa08c8998d952e023da457d97a3baa4c9dee4f7ccf44f2b27313181d10a9763cf23902ca
M2      0de7d18d039780f56e7d461a488f5710bb25b907fbb0308068ee981e20e1ccfa5c5922d47b4257a57f3ba26c8cee6f7c4f44f2b28eef077fae145d045bf961bf
output  7e329c32621ac7a0b6e5260a4ca33a3643d03847a2e39b76e787b53a8fd81407   (both blocks)
```

## Files

- `paper.pdf`, `paper.tex`: the note.
- `verify_sfs.py`: one-command verifier.
- `witnesses/witness_42r.json`: the 42-round pair.
- `witnesses/witness_41r.json`: the 41-round pair.
- `witnesses/witness_40r_ours.json`: a 40-round validation pair (shares the last 32 bytes, message words 8..15, of both blocks verbatim with the published AIMind pair; disclosed in the paper, not an independent result).
- `witnesses/witness_40r_aimind_third_party.json`: the published AIMind 40-round pair, for re-verification only.
- `authors_original/verify_41r_sfs_standalone.py`, `authors_original_42r/`: the finder's own standalone verifiers and raw 42-round witness text.
- `SHA256SUMS`: hashes of every file here (`sha256sum -c SHA256SUMS`).

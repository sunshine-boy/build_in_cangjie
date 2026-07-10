// BLS12_381Aggregation.cj — 自动翻译
// 源: org.bouncycastle.crypto.bls.BLS12_381Aggregation
// 模块: bouncycastle::crypto::bls

use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint

class BLS12_381Aggregation {

    static public func aggregate(signatures: Array<BLS12_381G2Point>): BLS12_381G2Point {
    if (signatures == null || signatures.size == 0)        {
            throw new IllegalArgumentException("signatures must be non-empty") {
    }
    for (i in 0..signatures.size) {
        if (signatures[i] == null)            {
                throw new IllegalArgumentException("signatures must not contain null") {
        }
    }
    let agg: BLS12_381G2Point = signatures[0]
    for (i in 0..signatures.size) {
        agg = agg.append(signatures[i])
    }
    return agg
    }

    static public func groupAndCheckIdentity(pks: Array<ECPoint>, hashedMsgs: Array<BLS12_381G2Point>): Array<Any> {
    let n: Int64 = pks.size
    let groupHashes: Array<BLS12_381G2Point> = Array<BLS12_381G2Point>(n)
    let groupPkSums: Array<ECPoint> = Array<ECPoint>(n)
    // Tracks |QK_set_i| > 1 to gate the spec line 12 conditional —
    // single-signer groups are never identity for any valid input PK,
    // so we only check the aggregate when something was added in.
    tional —nput PK,dded in.        boolean[] groupHasMultiple = new boolean[n]
    let numGroups: Int64 = 0
    // O(n^2) linear-scan grouping. Cheap in practice because
    // BLS12_381G2Point.equals is a pair of Fp^2 BigInteger compares
    // and typical aggregate sizes are small; a hash-based map could be
    // substituted later if profiling shows this matters.
    e becausecomparescould bematters.        for (int i = 0; i < n; ++i)        {
            int existing = -1;
            for (int j = 0; j < numGroups; ++j)
            {
                if (groupHashes[j].equals(hashedMsgs[i]))
                {
                    existing = j;
                    break;
                }
            }
            if (existing < 0)
            {
                groupHashes[numGroups] = hashedMsgs[i];
                groupPkSums[numGroups] = pks[i];
                numGroups++;
            }
            else
            {
                groupPkSums[existing] = groupPkSums[existing].add(pks[i]);
                groupHasMultiple[existing] = true;
            }
        }
    for (i in 0..numGroups) {
        if (groupHasMultiple[i] && groupPkSums[i].normalize().isInfinity()) {
            return null
        }
    }
    // Trim to actual group count for the caller's multi-pairing array build.
    ay build.        ECPoint[] trimmedPks = new ECPoint[numGroups]
    let trimmedHashes: Array<BLS12_381G2Point> = Array<BLS12_381G2Point>(numGroups)
    Array::copyOf(groupPkSums,  numGroups)
    Array::copyOf(groupHashes,  numGroups)
    return [trimmedPks, trimmedHashes]
    }

}
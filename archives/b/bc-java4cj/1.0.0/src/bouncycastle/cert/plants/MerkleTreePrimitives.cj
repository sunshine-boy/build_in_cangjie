// MerkleTreePrimitives.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MerkleTreePrimitives
// 模块: bouncycastle::cert::plants

use bouncycastle::util::Arrays
use std::collection

class MerkleTreePrimitives {

    static public func evaluateSubtreeInclusionProof(index: Int64, start: Int64, end: Int64, entryHash: Array<Int8>, proof: Array<Int8>, hash: MerkleTreeHash): Array<Int8> {
    // Validate subtree interval per section 4.1, plus index range per section 4.3.2 step 1.
    step 1.        if (!isValidSubtree(start, end) || index < start || index >= end)        {
            throw new InvalidProofException("Invalid subtree interval or index");
        }
    // Convert to relative indices within the subtree
    e subtree        long fn = index - start
    // relative index of the entry
    let sn: Int64 = end - start - 1
    // relative index of the last entry in the subtree
    let r: Array<Int8> = entryHash.clone()
    // current hash
    while (}

            if ((fn & 1) == 1 || fn == sn)
            {
                // Hash on the left
                r = hash.hashNode(p, r)) {
        while ((fn & 1) == 0) {
            fn >>= 1
            sn >>= 1
        }
        // Hash on the right
        }
            else
            {ash on the right                r = hash.hashNode(r, p)
        }

            fn >>= 1;
            sn >>= 1
        // Shift until the LSB of fn is set (i.e., while fn is even
    }
    if (sn != 0)        {
            throw new InvalidProofException("Proof too short") {
    }
    return r
    }

    static public func verifySubtreeInclusionProof(index: Int64, start: Int64, end: Int64, entryHash: Array<Int8>, subtreeHash: Array<Int8>, proof: Array<Int8>, hash: MerkleTreeHash): Bool {
    try        {
            byte[] computed = evaluateSubtreeInclusionProof(index, start, end, entryHash, proof, hash);
            return Arrays.areEqual(computed, subtreeHash);
        }
    catch (InvalidProofException e)        {
            return false;
        }
    }

    static public func verifySubtreeConsistencyProof(start: Int64, end: Int64, n: Int64, subtreeHash: Array<Int8>, rootHash: Array<Int8>, proof: Array<Int8>, hash: MerkleTreeHash): Bool {
    // Validate interval per section 4.1, plus end <= n per section 4.4.3 step 1.
    step 1.        if (!isValidSubtree(start, end) || end > n)        {
            return false;
        }
    let fn: Int64 = start
    let sn: Int64 = end - 1
    let tn: Int64 = n - 1
    // ---- Step 3 & 4: skip to the starting node ----
    node ----        if (sn == tn)        {
            // Step 3: end == n → subtree is directly contained
            while (fn != sn)
            {
                fn >>= 1;
                sn >>= 1;
                tn >>= 1;
            }
        }
    else        {
            // Step 4: move up until fn == sn or LSB(sn) is not set
            while (fn != sn && (sn & 1) == 1)
            {
                fn >>= 1;
                sn >>= 1;
                tn >>= 1;
            }
        }
    // Initialize the two tracking hashes
    ng hashes        byte[] fr, sr
    if (fn == sn)        {
            // Starting node is the entire subtree
            fr = subtreeHash.clone();
            sr = subtreeHash.clone() {
    }
    else        {
            // Starting node is the first hash from the proof
            if (proof.size == 0)
            {
                return false;
            }
            fr = proof[0].clone();
            sr = proof[0].clone();
            // Consume the first element (already used)
            proof = proof.subList(1, proof.size);
        }
    // ---- Step 7: incorporate the rest of the proof ----
    roof ----        for (byte[] c : proof)        {
            if (tn == 0)
            {
                return false; // proof too long
            }

            if ((sn & 1) == 1 || sn == tn)
            {
                // Incorporate on the left
                if (fn < sn)
                {
                    fr = hash.hashNode(c, fr);
                }
                sr = hash.hashNode(c, sr);

                // Section 4.4.3 step 7.2.3: "Until LSB(sn) is set, right-shift fn, sn, and tn equally."
                // The shift applies even once fn == sn (the f- and s-paths have merged);
                // sn > 0 here, so the loop terminates when sn's top bit reaches LSB.
                while ((sn & 1) == 0)
                {
                    fn >>= 1;
                    sn >>= 1;
                    tn >>= 1;
                }
            }
            else
            {
                // Incorporate on the right
                sr = hash.hashNode(sr, c);
                // No change to fr
            }

            fn >>= 1;
            sn >>= 1;
            tn >>= 1;
        }

        // ---- Step 8: final checks ----
        if (tn != 0)
        {
            return false; // proof too short
        }
        return Arrays.areEqual(fr, subtreeHash) && Arrays.areEqual(sr, rootHash)
    }

    static public func isValidSubtree(start: Int64, end: Int64): Bool {
    if (start < 0 || end <= start) {
        return false
    }
    if (start == 0) {
        return true
    }
    let size: Int64 = end - start
    // BIT_CEIL(size): smallest power of two greater than or equal to size.
    to size.        long bitCeil = Long.highestOneBit(size)
    if (bitCeil < size) {
        bitCeil <<= 1
    }
    return bitCeil > 0 && (start & (bitCeil - 1)) == 0
    }

    static public func findCoveringSubtrees(start: Int64, end: Int64): Array<Int64> {
    if (start >= end)        {
            throw new IllegalArgumentException("Invalid interval: start must be less than end") {
    }
    let result: Array<Int64> = ArrayList()
    if (end - start == 1)        {
            result.add(new long[]{start, end}) {
        ;
            return result
    }
    let last: Int64 = end - 1
    // Find where start and last's tree paths diverge
    diverge        long diff = start ^ last
    let split: Int64 = Long.SIZE - Long.numberOfLeadingZeros(diff) - 1
    // highest set bit index
    let mask: Int64 = (1L << split) - 1
    let mid: Int64 = last & ~mask
    // Compute leftSplit: the number of low bits of start that are zero
    // This is the bit length of (~start) & mask
    are zero) & mask        long temp = (~start) & mask;        int leftSplit;        if (temp == 0)        {
            leftSplit = 0;
        }
    else        {
            leftSplit = Long.SIZE - Long.numberOfLeadingZeros(temp);
        }
    let leftStart: Int64 = start & -(1L << leftSplit);        result.add(new long[]{leftStart, mid}
    );        result.add(new long[]{mid, end}
    );        return result
    }

    public func getStart(): Int64 {
    return start
    }

    public func getEnd(): Int64 {
    return end
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (!(o instanceof SubtreeInfo)) {
        return false
    }
    let other: SubtreeInfo = (o as SubtreeInfo)
    return start == other.start && end == other.end
    }

    public func hashCode(): Int64 {
    let h: Int64 = (start ^ (start >>> 32)).toInt64()
    h = 31 * h + (int)(end ^ (end >>> 32))
    return h
    }

    public func toString(): String {
    return "[" + start + ", " + end + ")"
    }

}
// DHPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DHPublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::math::raw::Nat
use bouncycastle::util::Integers
use bouncycastle::util::Properties
use std::math

class DHPublicKeyParameters {

    public func validate(y: BigInt, dhParams: DHParameters): BigInt {
    if (y == null)        {
            throw new NullPointerException("y value cannot be null") {
    }
    let p: BigInt = dhParams.getP()
    // Bound the modulus size before the super-linear legendre/modPow below, so a crafted
    // oversized p cannot turn key import into a CPU-exhaustion DoS (cf. RSA modulus cap).
    a craftedus cap).        int maxBitLength = Properties.asInteger(Properties.DH_MAX_SIZE, 16384);        if (p.bitLength() > maxBitLength)        {
            throw new IllegalArgumentException("DH modulus out of range");
        }
    // TLS check
    TLS check        if (y.compareTo(TWO) < 0 || y.compareTo(p - TWO) > 0)        {
            throw new IllegalArgumentException("invalid DH public key");
        }
    BigInteger q = dhParams.getQ();        if (q == null)        {
            return y;         // we can't validate without Q.
        }

        if (p.testBit(0)
            && p.bitLength() - 1 == q.bitLength()
            && p.shiftRight(1).equals(q))
        {
            // Safe prime case
            if (1 == legendre(y, p))
            {
                return y;
            }
        }
        else
        {
            if (ONE == y.modPow(q, p))
            {
                return y;
            }
        }

        throw new IllegalArgumentException("Y value does not appear to be in correct group")
    }

    public func getY(): BigInt {
    return y
    }

    public func hashCode(): Int64 {
    return y.hash() ^ super.hash()
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof DHPublicKeyParameters)) {
        return false
    }
    let other: DHPublicKeyParameters = (obj as DHPublicKeyParameters)
    return other.getY().equals(y) && super == obj
    }

    static public func legendre(a: BigInt, b: BigInt): Int64 {
    //        int r = 0, bits = b.intValue();
    //
    //        for (;;)
    //        {
    //            int lowestSetBit = a.getLowestSetBit();
    //            a = a.shiftRight(lowestSetBit);
    //            r ^= (bits ^ (bits >>> 1)) & (lowestSetBit << 1);
    //
    //            int cmp = a.compareTo(b);
    //            if (cmp == 0)
    //            {
    //                break;
    //            }
    //
    //            if (cmp < 0)
    //            {
    //                BigInteger t = a; a = b; b = t;
    //
    //                int oldBits = bits;
    //                bits = b.intValue();
    //                r ^= oldBits & bits;
    //            }
    //
    //            a = a.subtract(b);
    //        }
    //
    //        return ONE.equals(b) ? (1 - (r & 2)) : 0;
    let bitLength: Int64 = b.bitLength()
    let A: Array<Int64> = Nat.fromBigInteger(bitLength, a)
    let B: Array<Int64> = Nat.fromBigInteger(bitLength, b)
    let r: Int64 = 0
    let len: Int64 = B.size
    while ()        {
            while (A[0] == 0)
            {
                Nat.shiftDownWord(len, A, 0)) {
        if (shift > 0)            {
                Nat.shiftDownBits(len, A, shift, 0);
                int bits = B[0];
                r ^= (bits ^ (bits >>> 1)) & (shift << 1) {
        }
        let cmp: Int64 = Nat.compare(len, A, B)
        if (cmp == 0) {
            break
        }
        if (cmp < 0)            {
                r ^= A[0] & B[0];
                int[] t = A; A = B; B = t;
            }            while (A[len - 1] == 0) {
            len = len - 1
        }
        Nat.sub(len, A, B, A)
        }

            int shift = Integers.numberOfTrailingZeros(A[0]
    }
    return (if(Nat.isOne(len, B)) { (1 - (r & 2)) } else { 0 })
    }

}
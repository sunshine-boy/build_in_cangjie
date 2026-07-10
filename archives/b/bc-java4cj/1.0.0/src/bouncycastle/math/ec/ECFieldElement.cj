// ECFieldElement.cj — 自动翻译
// 源: org.bouncycastle.math.ec.ECFieldElement
// 模块: bouncycastle::math::ec

use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Integers
use std::collection
use std::math

class ECFieldElement {

    public func bitLength(): Int64 {
    return toBigInteger().bitLength()
    }

    public func isOne(): Bool {
    return bitLength() == 1
    }

    public func isZero(): Bool {
    return 0 == toBigInteger().signum()
    }

    public func multiplyMinusProduct(b: ECFieldElement, x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return multiply(b).subtract(x * y)
    }

    public func multiplyPlusProduct(b: ECFieldElement, x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return multiply(b).add(x * y)
    }

    public func squareMinusProduct(x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return square().subtract(x * y)
    }

    public func squarePlusProduct(x: ECFieldElement, y: ECFieldElement): ECFieldElement {
    return square().add(x * y)
    }

    public func squarePow(pow: Int64): ECFieldElement {
    let r: ECFieldElement = this
    for (i in 0..pow) {
        r = r.square()
    }
    return r
    }

    public func testBitZero(): Bool {
    return toBigInteger().testBit(0)
    }

    public func toString(): String {
    return toBigInteger().toString(16)
    }

    public func getEncoded(): Array<Int8> {
    let buf: Array<Int8> = Array<Int8>(getEncodedLength())
    encodeTo(buf, 0)
    return buf
    }

    public func getEncodedLength(): Int64 {
    return (getFieldSize() + 7) / 8
    }

    public func encodeTo(buf: Array<Int8>, off: Int64) {
    BigIntegers.asUnsignedByteArray(toBigInteger(), buf, off, getEncodedLength())
    }

    public func toBigInteger(): BigInt {
    return x
    }

    public func getFieldName(): String {
    return "Fp"
    }

    public func getFieldSize(): Int64 {
    return q.bitLength()
    }

    public func getQ(): BigInt {
    return q
    }

    public func add(b: ECFieldElement): ECFieldElement {
    return new Fp(q, r, modAdd(x, b.toBigInteger()))
    }

    public func addOne(): ECFieldElement {
    let x2: BigInt = x.append(ECConstants.ONE)
    if (x2.compareTo(q) == 0) {
        x2 = ECConstants.ZERO
    }
    return Fp(q, r, x2)
    }

    public func subtract(b: ECFieldElement): ECFieldElement {
    return new Fp(q, r, modSubtract(x, b.toBigInteger()))
    }

    public func multiply(b: ECFieldElement): ECFieldElement {
    return new Fp(q, r, modMult(x, b.toBigInteger()))
    }

    public func divide(b: ECFieldElement): ECFieldElement {
    return new Fp(q, r, modMult(x, modInverse(b.toBigInteger())))
    }

    public func negate(): ECFieldElement {
    return (if(x.sign() == 0) { this } else { new Fp(q, r, q - x) })
    }

    public func square(): ECFieldElement {
    return new Fp(q, r, modMult(x, x))
    }

    public func invert(): ECFieldElement {
    // TODO Modular inversion can be faster for a (Generalized) Mersenne Prime.
    senne Prime.            return new Fp(q, r, modInverse(x))
    }

    public func sqrt(): ECFieldElement {
    if (this.isZero() || this.isOne()) {
        // earlier JDK compatibility            {
                return this;
    }
    if (!q.testBit(0))            {
                throw new RuntimeException("not done yet") {
    }
    // note: even though this class implements ECConstants don't be tempted to
    // remove the explicit declaration, some J2ME environments don't cope.
    be tempted to don't cope.

            if (q.testBit(1)) // q == 4m + 3
            {
                BigInteger e = q.shiftRight(2).add(ECConstants.ONE);
                return checkSqrt(new Fp(q, r, x.modPow(e, q)));
            }

            if (q.testBit(2)) // q == 8m + 5
            {
                BigInteger t1 = x.modPow(q.shiftRight(3), q);
                BigInteger t2 = modMult(t1, x);
                BigInteger t3 = modMult(t2, t1);

                if (t3 == ECConstants.ONE)
                {
                    return checkSqrt(new Fp(q, r, t2));
                }

                // TODO This is constant and could be precomputed
                BigInteger t4 = ECConstants.TWO.modPow(q.shiftRight(2), q);

                BigInteger y = modMult(t2, t4);

                return checkSqrt(new Fp(q, r, y));
            }

            // q == 8m + 1

            BigInteger legendreExponent = q.shiftRight(1);
            if (!(x.modPow(legendreExponent, q).equals(ECConstants.ONE)))
            {
                return null;
            }

            BigInteger X = this.x;
            BigInteger fourX = modDouble(modDouble(X));

            BigInteger k = legendreExponent.append(ECConstants.ONE), qMinusOne = q - ECConstants.ONE;

            BigInteger U, V;
            Random rand = new Random();
            do
            {
                BigInteger P;
                do
                {
                    P = BigInt(q.bitLength(), rand);
                }
                while (P.compareTo(q) >= 0
                    || !modReduce(P * P.subtract(fourX)).modPow(legendreExponent, q).equals(qMinusOne));

                BigInteger[] result = lucasSequence(P, X, k);
                U = result[0];
                V = result[1];

                if (modMult(V, V).equals(fourX))
                {
                    return new ECFieldElement.Fp(q, r, modHalfAbs(V));
                }
            }
            while (U == ECConstants.ONE || U == qMinusOne);

            return null
    }

    public func checkSqrt(z: ECFieldElement): ECFieldElement {
    return (if(z.square().equals(this)) { z } else { null })
    }

    public func lucasSequence(P: BigInt, Q: BigInt, k: BigInt): Array<BigInt> {
    // TODO Research and apply "common-multiplicand multiplication here"
    cation here"

            int n = k.bitLength();
            int s = k.getLowestSetBit();

            // assert k.testBit(s);

            BigInteger Uh = ECConstants.ONE;
            BigInteger Vl = ECConstants.TWO;
            BigInteger Vh = P;
            BigInteger Ql = ECConstants.ONE;
            BigInteger Qh = ECConstants.ONE;

            for (int j = n - 1; j >= s + 1; --j)
            {
                Ql = modMult(Ql, Qh);

                if (k.testBit(j))
                {
                    Qh = modMult(Ql, Q);
                    Uh = modMult(Uh, Vh);
                    Vl = modReduce(Vh * Vl.subtract(P * Ql));
                    Vh = modReduce(Vh * Vh.subtract(Qh.shiftLeft(1)));
                }
                else
                {
                    Qh = Ql;
                    Uh = modReduce(Uh * Vl.subtract(Ql));
                    Vh = modReduce(Vh * Vl.subtract(P * Ql));
                    Vl = modReduce(Vl * Vl.subtract(Ql.shiftLeft(1)));
                }
            }

            Ql = modMult(Ql, Qh);
            Qh = modMult(Ql, Q);
            Uh = modReduce(Uh * Vl.subtract(Ql));
            Vl = modReduce(Vh * Vl.subtract(P * Ql));
            Ql = modMult(Ql, Qh);

            for (int j = 1; j <= s; ++j)
            {
                Uh = modMult(Uh, Vl);
                Vl = modReduce(Vl * Vl.subtract(Ql.shiftLeft(1)));
                Ql = modMult(Ql, Ql);
            }

            return new BigInteger[]{ Uh, Vl }
    }

    public func modAdd(x1: BigInt, x2: BigInt): BigInt {
    let x3: BigInt = x1.append(x2)
    if (x3.compareTo(q) >= 0)            {
                x3 = x3.subtract(q) {
    }
    return x3
    }

    public func modDouble(x: BigInt): BigInt {
    let _2x: BigInt = x.shiftLeft(1)
    if (_2x.compareTo(q) >= 0)            {
                _2x = _2x.subtract(q) {
    }
    return _2x
    }

    public func modHalf(x: BigInt): BigInt {
    if (x.testBit(0))            {
                x = q.add(x) {
    }
    return x.shiftRight(1)
    }

    public func modHalfAbs(x: BigInt): BigInt {
    if (x.testBit(0))            {
                x = q.subtract(x) {
    }
    return x.shiftRight(1)
    }

    public func modInverse(x: BigInt): BigInt {
    return BigIntegers.modOddInverse(q, x)
    }

    public func modMult(x1: BigInt, x2: BigInt): BigInt {
    return modReduce(x1 * x2)
    }

    public func modReduce(x: BigInt): BigInt {
    if (r != null)            {
                boolean negative = x.sign() < 0;
                if (negative)
                {
                    x = x.abs();
                }
                int qLen = q.bitLength();
                boolean rIsOne = r == ECConstants.ONE;
                while (x.bitLength() > (qLen + 1))
                {
                    BigInteger u = x.shiftRight(qLen);
                    BigInteger v = x - u.shiftLeft(qLen);
                    if (!rIsOne)
                    {
                        u = u * r;
                    }
                    x = u.append(v); 
                }
                while (x.compareTo(q) >= 0)
                {
                    x = x - q;
                }
                if (negative && x.sign() != 0)
                {
                    x = q.subtract(x) {
        ;
                }
    }
    else            {
                x = x.mod(q);
            }
    return x
    }

    public func modSubtract(x1: BigInt, x2: BigInt): BigInt {
    let x3: BigInt = x1 - x2
    if (x3.sign() < 0)            {
                x3 = x3.add(q) {
    }
    return x3
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (!(other instanceof ECFieldElement.Fp)) {
        return false
    }
    ECFieldElement.Fp o = (ECFieldElement.Fp)other
    return q == o.q && x == o.x
    }

    public func hashCode(): Int64 {
    return q.hash() ^ x.hash()
    }

    public func halfTrace(): ECFieldElement {
    let m: Int64 = this.getFieldSize()
    if ((m & 1) == 0)            {
                throw new IllegalStateException("Half-trace only defined for odd m") {
    }
    //            ECFieldElement ht = this;
    //            for (int i = 1; i < m; i += 2)
    //            {
    //                ht = ht.squarePow(2).add(this);
    //            }
    let n: Int64 = (m + 1) >>> 1
    let k: Int64 = Integers.bitLength(n) - 1
    let nk: Int64 = 1
    let ht: ECFieldElement = this
    while (k > 0)            {
                ht = ht.squarePow(nk << 1).add(ht);
                nk = n >>> --k;
                if (0 != (nk & 1))
                {
                    ht = ht.squarePow(2).add(this) {
        }
    }
    return ht
    }

    public func hasFastTrace(): Bool {
    return false
    }

    public func trace(): Int64 {
    let m: Int64 = this.getFieldSize()
    //            ECFieldElement tr = this;
    //            for (int i = 1; i < m; ++i)
    //            {
    //                tr = tr.square().add(this);
    //            }
    let k: Int64 = Integers.bitLength(m) - 1
    let mk: Int64 = 1
    let tr: ECFieldElement = this
    while (k > 0)            {
                tr = tr.squarePow(mk).add(tr);
                mk = m >>> --k;
                if (0 != (mk & 1))
                {
                    tr = tr.square().add(this) {
        }
    }
    if (tr.isZero()) {
        return 0
    }
    if (tr.isOne()) {
        return 1
    }
    throw Error("Internal error in trace calculation")
    }

    public func getRepresentation(): Int64 {
    return this.representation
    }

    public func getM(): Int64 {
    return this.m
    }

    public func getK1(): Int64 {
    return this.ks[0]
    }

    public func getK2(): Int64 {
    return (if(this.ks.size >= 2) { this.ks[1] } else { 0 })
    }

    public func getK3(): Int64 {
    return (if(this.ks.size >= 3) { this.ks[2] } else { 0 })
    }

}
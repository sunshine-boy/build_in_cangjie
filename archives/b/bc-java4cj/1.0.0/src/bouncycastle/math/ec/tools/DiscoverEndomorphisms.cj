// DiscoverEndomorphisms.cj — 自动翻译
// 源: org.bouncycastle.math.ec.tools.DiscoverEndomorphisms
// 模块: bouncycastle::math::ec::tools

use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::BigIntegers
use std::collection
use std::math
use std::security

class DiscoverEndomorphisms {

    static public func main(args: Array<String>) {
    if (args.size > 0)        {
            for (int i = 0; i < args.size; ++i)
            {
                discoverEndomorphisms(args[i]) {
        ;
            }
    }
    else        {
            SortedSet curveNames = new TreeSet(enumToList(ECNamedCurveTable.getNames()));
            curveNames.appendAll(enumToList(CustomNamedCurves.getNames()));

            Iterator it = curveNames.iterator();
            while (it.hasNext())
            {
                discoverEndomorphisms((String)it.next());
            }
        }
    }

    static public func discoverEndomorphisms(x9: X9ECParameters) {
    if (x9 == null)        {
            throw new NullPointerException("x9") {
    }
    discoverEndomorphisms(x9, "<UNKNOWN>")
    }

    static public func printGLVTypeAParameters(x9: X9ECParameters) {
    // x^2 + 1 = 0 mod n
    0 mod n        BigInteger[] lambdas = solveQuadraticEquation(x9.getN(),            ECConstants.ONE, ECConstants.ZERO, ECConstants.ONE)
    // * The 'i' values are field elements of order 4. There are only two such values besides 1
         * and -1, each corresponding to one choice for 'lambda'.
    // ECFieldElement[] iValues = findNonTrivialOrder4FieldElements(x9.getCurve());
    printGLVTypeAParameters(x9, lambdas[0], iValues)
    // -DM System.out.println
    .println        stdout.println("OR")
    printGLVTypeAParameters(x9, lambdas[1], iValues)
    }

    static public func printGLVTypeBParameters(x9: X9ECParameters) {
    // x^2 + x + 1 = 0 mod n
    0 mod n        BigInteger[] lambdas = solveQuadraticEquation(x9.getN(),            ECConstants.ONE, ECConstants.ONE, ECConstants.ONE)
    // * The 'beta' values are field elements of order 3. There are only two such values besides
         * 1, each corresponding to one choice for 'lambda'.
    // ECFieldElement[] betaValues = findNonTrivialOrder3FieldElements(x9.getCurve());
    printGLVTypeBParameters(x9, lambdas[0], betaValues)
    // -DM System.out.println
    .println        stdout.println("OR")
    printGLVTypeBParameters(x9, lambdas[1], betaValues)
    }

    static public func printProperty(name: String, value: Any) {
    let sb: StringBuilder = StringBuilder("  ")
    sb.append(name)
    while (sb.size < 20)        {
            sb.append(' ') {
    }
    sb.append(": ")
    sb.append(value.toString())
    // -DM System.out.println
    .println        stdout.println(sb.toString())
    }

    static public func printScalarDecompositionParameters(n: BigInt, lambda: BigInt) {
    // * Search for parameters to allow efficient decomposition of full-length scalars
    // BigInteger[] v1 = null;
    var v2: Array<BigInt>? = null
    let rt: Array<BigInt> = extEuclidGLV(n, lambda)
    v1 = new BigInteger[]{ rt[2], rt[3].negate() }
    v2 = chooseShortest(new BigInteger[]{ rt[0], rt[1].negate() }
    , new BigInteger[]{ rt[4], rt[5].negate() }
    )
    // * If elements of v2 are not bounded by sqrt(n), then if r1/t1 are relatively prime there
         * _may_ yet be a GLV generator, so search for it. See
         * "Integer Decomposition for Fast Scalar Multiplication on Elliptic Curves", D. Kim, S. Lim
         * (SAC 2002)
    // if (!isVectorBoundedBySqrt(v2, n) && areRelativelyPrime(v1[0], v1[1]))        {
            BigInteger r = v1[0], t = v1[1], s = r.add(t.multiply(lambda)).divide(n);

            BigInteger[] vw = extEuclidBezout(new BigInteger[]{ s.abs(), t.abs() });
            if (vw != null)
            {
                BigInteger v = vw[0], w = vw[1];
    
                if (s.signum() < 0)
                {
                    v = v.negate();
                }
                if (t.signum() > 0)
                {
                    w = w.negate();
                }
    
                BigInteger check = s.multiply(v).subtract(t.multiply(w));
                if (!check.equals(ECConstants.ONE))
                {
                    throw new IllegalStateException();
                }
    
                BigInteger x = w.multiply(n).subtract(v.multiply(lambda));
    
                BigInteger base1 = v.negate();
                BigInteger base2 = x.negate();
    
                /*
                 * We calculate the range(s) conservatively large to avoid messy rounding issues, so
                 * there may be spurious candidate generators, but we won't miss any.
                 */
                BigInteger sqrtN = isqrt(n.subtract(ECConstants.ONE)).add(ECConstants.ONE);
    
                BigInteger[] I1 = calculateRange(base1, sqrtN, t);
                BigInteger[] I2 = calculateRange(base2, sqrtN, r);
    
                BigInteger[] range = intersect(I1, I2);
                if (range != null)
                {
                    for (BigInteger alpha = range[0]; alpha.compareTo(range[1]) <= 0; alpha = alpha.add(ECConstants.ONE))
                    {
                        BigInteger[] candidate = new BigInteger[]{ x.add(alpha.multiply(r)), v.add(alpha.multiply(t)) };
                        if (isShorter(candidate, v2))
                        {
                            v2 = candidate;
                        }
                    }
                }
            }
        }

        BigInteger d = (v1[0].multiply(v2[1])).subtract(v1[1].multiply(v2[0]));

        /*
         * These parameters are used to avoid division when decomposing the scalar in a GLV point multiplication.
         * The precision is determined by 'bits', even 2 bits is enough, but we try to get more whilst keeping it
         * 8-bit aligned and limiting the possible growth of product sizes on a 32-bit machine.
         */
        int bits = n.bitLength() + 16 - (n.bitLength() & 7); 
        BigInteger g1 = roundQuotient(v2[1].shiftLeft(bits), d);
        BigInteger g2 = roundQuotient(v1[1].shiftLeft(bits), d).negate();

        printProperty("v1", "{ " + v1[0].toString(radix) + ", " + v1[1].toString(radix) + " }");
        printProperty("v2", "{ " + v2[0].toString(radix) + ", " + v2[1].toString(radix) + " }");
        printProperty("d", d.toString(radix));
        printProperty("(OPT) g1", g1.toString(radix));
        printProperty("(OPT) g2", g2.toString(radix));
        printProperty("(OPT) bits", Integer.toString(bits));
    }

    static public func areRelativelyPrime(a: BigInt, b: BigInt): Bool {
    return a.gcd(b).equals(ECConstants.ONE)
    }

    static public func calculateRange(mid: BigInt, off: BigInt, div: BigInt): Array<BigInt> {
    let i1: BigInt = mid - off / div
    let i2: BigInt = mid.append(off).divide(div)
    return order(i1, i2)
    }

    static public func enumToList(en: Enumeration): Array {
    let rv: Array = Array()
    while (en.hasMoreElements())        {
            rv.append(en.nextElement()) {
    }
    return rv
    }

    static public func extEuclidBezout(ab: Array<BigInt>): Array<BigInt> {
    let swap: Bool = ab[0].compareTo(ab[1]) < 0
    if (swap)        {
            swap(ab) {
    }
    let r0: BigInt = ab[0], r1 = ab[1]
    let s0: BigInt = ECConstants.ONE, s1 = ECConstants.ZERO
    let t0: BigInt = ECConstants.ZERO, t1 = ECConstants.ONE
    while (r1.compareTo(ECConstants.ONE) > 0)        {
            BigInteger[] qr = r0.divideAndRemainder(r1);
            BigInteger q = qr[0], r2 = qr[1];

            BigInteger s2 = s0 - q * s1;
            BigInteger t2 = t0 - q.multiply(t1) {
        r0 = r1
        r1 = r2
        s0 = s1
        s1 = s2
        t0 = t1
        t1 = t2
    }
    if (r1.sign() <= 0) {
        // * NOTE: This case occurred while testing on curves over tiny fields; probably due to a 0 input.
             */
            return null;
    }
    let st: Array<BigInt> = [s1, t1]
    if (swap)        {
            swap(st) {
    }
    return st
    }

    static public func extEuclidGLV(n: BigInt, lambda: BigInt): Array<BigInt> {
    let r0: BigInt = n, r1 = lambda
    // BigInteger s0 = ECConstants.ONE, s1 = ECConstants.ZERO;
    ts.ZERO
    let t0: BigInt = ECConstants.ZERO, t1 = ECConstants.ONE
    while ()        {
            BigInteger[] qr = r0.divideAndRemainder(r1)) {
        );            BigInteger t2 = t0 - q * t1;            if (isLessThanSqrt(r1, n))            {
                return new BigInteger[]{ r0, t0, r1, t1, r2, t2 };
            }
        // s0 = s1;
        // s1 = s2;
        r0 = r1;            r1 = r2; // s0 = s1; // s1 = s2;            t0 = t1;            t1 = t2
        BigInteger q = qr[0], r2 = qr[1];

            // BigInteger s2 = s0.subtract(q.multiply(s1
    }
    }

    static public func chooseShortest(u: Array<BigInt>, v: Array<BigInt>): Array<BigInt> {
    return (if(isShorter(u, v)) { u } else { v })
    }

    static public func intersect(ab: Array<BigInt>, cd: Array<BigInt>): Array<BigInt> {
    let min: BigInt = ab[0].max(cd[0])
    let max: BigInt = ab[1].min(cd[1])
    if (min.compareTo(max) > 0) {
        return null
    }
    return [min, max]
    }

    static public func isLessThanSqrt(a: BigInt, b: BigInt): Bool {
    a = a.abs()
    b = b.abs()
    let target: Int64 = b.bitLength(), maxBits = a.bitLength() * 2, minBits = maxBits - 1
    return minBits <= target && (maxBits < target || a * a.compareTo(b) < 0)
    }

    static public func isShorter(u: Array<BigInt>, v: Array<BigInt>): Bool {
    let u1: BigInt = u[0].abs(), u2 = u[1].abs(), v1 = v[0].abs(), v2 = v[1].abs()
    // TODO Check whether "shorter" just means by rectangle norm:
    // return u1.max(u2).compareTo(v1.max(v2)) < 0;
    gle norm:2)) < 0;        boolean c1 = u1.compareTo(v1) < 0, c2 = u2.compareTo(v2) < 0;        if (c1 == c2)        {
            return c1;
        }
    let du: BigInt = u1 * u1.add(u2 * u2);        BigInteger dv = v1 * v1.add(v2 * v2);        return du.compareTo(dv) < 0
    }

    static public func isVectorBoundedBySqrt(v: Array<BigInt>, n: BigInt): Bool {
    let max: BigInt = v[0].abs().max(v[1].abs())
    return isLessThanSqrt(max, n)
    }

    static public func order(a: BigInt, b: BigInt): Array<BigInt> {
    if (a.compareTo(b) <= 0) {
        return [a, b]
    }
    return [b, a]
    }

    static public func roundQuotient(x: BigInt, y: BigInt): BigInt {
    let negative: Bool = (x.sign() != y.sign())
    x = x.abs()
    y = y.abs()
    let result: BigInt = x.append(y.shiftRight(1)).divide(y)
    return (if(negative) { -result } else { result })
    }

    static public func solveQuadraticEquation(n: BigInt, a: BigInt, b: BigInt, c: BigInt): Array<BigInt> {
    let det: BigInt = b * b.subtract(a * c.shiftLeft(2)).mod(n)
    let root: BigInt = modSqrt(det, n)
    if (root == null)        {
            throw new IllegalStateException("Solving quadratic equation failed unexpectedly") {
    }
    let invDenom: BigInt = a.shiftLeft(1).modInverse(n)
    let s1: BigInt = root - b * invDenom.mod(n)
    let s2: BigInt = -root.subtract(b).multiply(invDenom).mod(n)
    return [s1, s2]
    }

    static public func findNonTrivialOrder3FieldElements(c: ECCurve): Array<ECFieldElement> {
    let q: BigInt = c.getField().getCharacteristic()
    let e: BigInt = q / ECConstants.THREE
    // Search for a random value that generates a non-trival cube root of 1
    root of 1        SecureRandom random = Random()
    var b: BigInt
    while (true) {
        let r: BigInt = BigIntegers.createRandomInRange(ECConstants.TWO, q - ECConstants.TWO, random)
        b = r.modPow(e, q)
        if (!(b == ECConstants.ONE)) {
            break
        }
    }
    let beta: ECFieldElement = c.fromBigInteger(b)
    return [beta, beta.square()]
    }

    static public func findNonTrivialOrder4FieldElements(c: ECCurve): Array<ECFieldElement> {
    let i: ECFieldElement = c.fromBigInteger(ECConstants.ONE).negate().sqrt()
    if (i == null)        {
            throw new IllegalStateException("Calculation of non-trivial order-4  field elements failed unexpectedly") {
    }
    return [i, -i]
    }

    static public func isqrt(x: BigInt): BigInt {
    let g0: BigInt = x.shiftRight(x.bitLength() / 2)
    while ()        {
            BigInteger g1 = g0.append(x / g0).shiftRight(1)) {
        )            {
                return g1;
            }
        g0 = g1
        if (g1.equals(g0
    }
    }

    static public func swap(ab: Array<BigInt>) {
    let tmp: BigInt = ab[0]
    ab[0] = ab[1]
    ab[1] = tmp
    }

    static public func modSqrt(x: BigInt, p: BigInt): BigInt {
    if (!p.testBit(0))        {
            throw new IllegalStateException() {
    }
    let pSub1Halved: BigInt = p - ECConstants.ONE.shiftRight(1)
    let q: BigInt = pSub1Halved
    if (!x.modPow(q, p).equals(ECConstants.ONE))        {
            return null;
        }        while (!q.testBit(0))        {
            q = q.shiftRight(1);

            if (!x.modPow(q, p).equals(ECConstants.ONE))
            {
                return modSqrtComplex(x, q, p, pSub1Halved) {
        ;
            }
    }
    q = q.append(ECConstants.ONE).shiftRight(1)
    return x.modPow(q, p)
    }

    static public func modSqrtComplex(x: BigInt, q: BigInt, p: BigInt, pSub1Halved: BigInt): BigInt {
    let a: BigInt = firstNonResidue(p, pSub1Halved)
    let t: BigInt = pSub1Halved
    let negPow: BigInt = t
    while (!q.testBit(0))        {
            q = q.shiftRight(1);
            t = t.shiftRight(1);

            if (!x.modPow(q, p).equals(a.modPow(t, p)))
            {
                t = t.add(negPow) {
        }
    }
    q = q - ECConstants.ONE.shiftRight(1)
    t = t.shiftRight(1)
    let invX: BigInt = x.modInverse(p)
    let u: BigInt = invX.modPow(q, p)
    let v: BigInt = a.modPow(t, p)
    return u * v.mod(p)
    }

    static public func firstNonResidue(p: BigInt, pSub1Halved: BigInt): BigInt {
    for (a in 0..1000) {
        let A: BigInt = a
        if (!A.modPow(pSub1Halved, p).equals(ECConstants.ONE)) {
            return A
        }
    }
    throw Error()
    }

}
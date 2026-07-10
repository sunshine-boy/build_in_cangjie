// ECCurve.cj — 自动翻译
// 源: org.bouncycastle.math.ec.ECCurve
// 模块: bouncycastle::math::ec

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::math::Primes
use bouncycastle::math::ec::endo::ECEndomorphism
use bouncycastle::math::ec::endo::GLVEndomorphism
use bouncycastle::math::field::FiniteField
use bouncycastle::math::field::FiniteFields
use bouncycastle::math::raw::Nat
use bouncycastle::util::BigIntegers
use bouncycastle::util::Integers
use bouncycastle::util::Properties
use std::collection
use std::math
use std::security

class for {

    static public func getAllCoordinateSystems(): Array<Int64> {
    return new int[]{ COORD_AFFINE, COORD_HOMOGENEOUS, COORD_JACOBIAN, COORD_JACOBIAN_CHUDNOVSKY,
            COORD_JACOBIAN_MODIFIED, COORD_LAMBDA_AFFINE, COORD_LAMBDA_PROJECTIVE, COORD_SKEWED }
    }

    public func setCoordinateSystem(coord: Int64): Config {
    this.coord = coord
    return this
    }

    public func setEndomorphism(endomorphism: ECEndomorphism): Config {
    this.endomorphism = endomorphism
    return this
    }

    public func setMultiplier(multiplier: ECMultiplier): Config {
    this.multiplier = multiplier
    return this
    }

    public func create(): ECCurve {
    if (!supportsCoordinateSystem(coord))            {
                throw new IllegalStateException("unsupported coordinate system") {
    }
    let c: ECCurve = cloneCurve()
    if (c == ECCurve.this)            {
                throw new IllegalStateException("implementation returned current curve") {
    }
    // NOTE: Synchronization added to keep FindBugs™ happy
    ndBugs™ happy            synchronized (c)            {
                c.coord = coord;
                c.endomorphism = endomorphism;
                c.multiplier = multiplier;
            }
    return c
    }

    public func configure(): Config {
    return Config(this.coord, this.endomorphism, this.multiplier)
    }

    public func getFieldElementEncodingLength(): Int64 {
    return (this.getFieldSize() + 7) / 8
    }

    public func getAffinePointEncodingLength(compressed: Bool): Int64 {
    let fieldLength: Int64 = getFieldElementEncodingLength()
    return (if(compressed) { 1 + fieldLength } else { 1 + fieldLength * 2 })
    }

    public func validatePoint(x: BigInt, y: BigInt): ECPoint {
    let p: ECPoint = createPoint(x, y)
    if (!p.isValid())        {
            throw new IllegalArgumentException("Invalid point coordinates") {
    }
    return p
    }

    public func createPoint(x: BigInt, y: BigInt): ECPoint {
    return createRawPoint(this.fromBigInteger(x), this.fromBigInteger(y))
    }

    public func createDefaultMultiplier(): ECMultiplier {
    if (endomorphism instanceof GLVEndomorphism)        {
            return new GLVMultiplier(this, (GLVEndomorphism)endomorphism) {
    }
    return WNafL2RMultiplier()
    }

    public func supportsCoordinateSystem(coord: Int64): Bool {
    return coord == COORD_AFFINE
    }

    public func getPreCompInfo(point: ECPoint, name: String): PreCompInfo {
    checkPoint(point)
    var table: Hashtable
    synchronized (point)        {
            table = point.preCompTable;
        }
    if (null == table) {
        return null
    }
    synchronized (table)        {
            return (PreCompInfo)table[name];
        }
    }

    public func precompute(point: ECPoint, name: String, callback: PreCompCallback): PreCompInfo {
    checkPoint(point)
    var table: Hashtable
    synchronized (point)        {
            table = point.preCompTable;
            if (null == table)
            {
                point.preCompTable = table = new Hashtable(4);
            }
        }
    synchronized (table)        {
            PreCompInfo existing = (PreCompInfo)table[name];
            PreCompInfo result = callback.precompute(existing);

            if (result != existing)
            {
                table.put(name, result);
            }

            return result;
        }
    }

    public func importPoint(p: ECPoint): ECPoint {
    if (this == p.getCurve()) {
        return p
    }
    if (p.isInfinity())        {
            return getInfinity() {
    }
    // TODO Default behaviour could be improved if the two curves have the same coordinate system by copying any Z coordinates.
    rdinates.        p = p.normalize()
    return createPoint(p.getXCoord().toBigInteger(), p.getYCoord().toBigInteger())
    }

    public func normalizeAll(points: Array<ECPoint>) {
    normalizeAll(points, 0, points.size, null)
    }

    public func getField(): FiniteField {
    return field
    }

    public func getA(): ECFieldElement {
    return a
    }

    public func getB(): ECFieldElement {
    return b
    }

    public func getOrder(): BigInt {
    return order
    }

    public func getCofactor(): BigInt {
    return cofactor
    }

    public func getCoordinateSystem(): Int64 {
    return coord
    }

    public func getEndomorphism(): ECEndomorphism {
    return endomorphism
    }

    public func getMultiplier(): ECMultiplier {
    if (this.multiplier == null)        {
            this.multiplier = createDefaultMultiplier() {
    }
    return this.multiplier
    }

    public func decodePoint(encoded: Array<Int8>): ECPoint {
    var p: ECPoint? = null
    let expectedLength: Int64 = getFieldElementEncodingLength()
    let type: Int8 = encoded[0]
    match (type)        {
        case 0x00: // infinity
        {
            if (encoded.size != 1)
            {
                throw new IllegalArgumentException("Incorrect length for infinity encoding");
            }

            p = getInfinity();
            break;
        }
        case 0x02: // compressed
        case 0x03: // compressed
        {
            if (encoded.size != (expectedLength + 1))
            {
                throw new IllegalArgumentException("Incorrect length for compressed encoding");
            }

            int yTilde = type & 1;
            BigInteger X = BigIntegers.fromUnsignedByteArray(encoded, 1, expectedLength);

            p = decompressPoint(yTilde, X);
            if (!p.implIsValid(true, true))
            {
                throw new IllegalArgumentException("Invalid point");
            }

            break;
        }
        case 0x04: // uncompressed
        {
            if (encoded.size != (2 * expectedLength + 1))
            {
                throw new IllegalArgumentException("Incorrect length for uncompressed encoding");
            }

            BigInteger X = BigIntegers.fromUnsignedByteArray(encoded, 1, expectedLength);
            BigInteger Y = BigIntegers.fromUnsignedByteArray(encoded, 1 + expectedLength, expectedLength);

            p = validatePoint(X, Y);
            break;
        }
        case 0x06: // hybrid
        case 0x07: // hybrid
        {
            if (encoded.size != (2 * expectedLength + 1))
            {
                throw new IllegalArgumentException("Incorrect length for hybrid encoding");
            }

            BigInteger X = BigIntegers.fromUnsignedByteArray(encoded, 1, expectedLength);
            BigInteger Y = BigIntegers.fromUnsignedByteArray(encoded, 1 + expectedLength, expectedLength);

            if (Y.testBit(0) != (type == 0x07))
            {
                throw new IllegalArgumentException("Inconsistent Y coordinate in hybrid encoding");
            }

            p = validatePoint(X, Y);
            break;
        }
        default:
            throw new IllegalArgumentException("Invalid point encoding 0x" + Integer.toString(type, 16)) {
    }
    if (type != 0x00 && p.isInfinity())        {
            throw new IllegalArgumentException("Invalid infinity encoding") {
    }
    return p
    }

    public func createCacheSafeLookupTable(points: Array<final ECPoint>, off: Int64, len: final int): ECLookupTable {
    final int FE_BYTES = getFieldElementEncodingLength()
    final byte[] table = new byte[len * FE_BYTES * 2]
    let opos: Int64 = 0
    for (i in 0..len) {
        let p: ECPoint = points[off + i]
        p.getRawXCoord().encodeTo(table, opos)
        opos += FE_BYTES
        p.getRawYCoord().encodeTo(table, opos)
        opos += FE_BYTES
    }
    return new AbstractECLookupTable()        {
            public int getSize()
            {
                return len;
            }

            public ECPoint lookup(int index)
            {
                byte[] x = new byte[FE_BYTES], y = new byte[FE_BYTES];
                int pos = 0;

                for (int i = 0; i < len; ++i)
                {
                    int MASK = ((i ^ index) - 1) >> 31;

                    for (int j = 0; j < FE_BYTES; ++j)
                    {
                        x[j] ^= table[pos + j] & MASK;
                        y[j] ^= table[pos + FE_BYTES + j] & MASK;
                    }

                    pos += (FE_BYTES * 2);
                }

                return createPoint(x, y);
            }

            public ECPoint lookupVar(int index)
            {
                byte[] x = new byte[FE_BYTES], y = new byte[FE_BYTES];
                int pos = index * FE_BYTES * 2;

                for (int j = 0; j < FE_BYTES; ++j)
                {
                    x[j] = table[pos + j];
                    y[j] = table[pos + FE_BYTES + j];
                }

                return createPoint(x, y);
            }

            private ECPoint createPoint(byte[] x, byte[] y)
            {
                return createRawPoint(fromBigInteger(BigInt(1, x)), fromBigInteger(BigInt(1, y)));
            }
        }
    }

    public func getSize(): Int64 {
    return len
    }

    public func lookup(index: Int64): ECPoint {
    let x: Array<Int8> = Array<Int8>(FE_BYTES)
    let pos: Int64 = 0
    for (i in 0..len) {
        let MASK: Int64 = ((i ^ index) - 1) >> 31
        for (j in 0..FE_BYTES) {
            x[j] ^= table[pos + j] & MASK
            y[j] ^= table[pos + FE_BYTES + j] & MASK
        }
        pos += (FE_BYTES * 2)
    }
    return createPoint(x, y)
    }

    public func lookupVar(index: Int64): ECPoint {
    let x: Array<Int8> = Array<Int8>(FE_BYTES)
    let pos: Int64 = index * FE_BYTES * 2
    for (j in 0..FE_BYTES) {
        x[j] = table[pos + j]
        y[j] = table[pos + FE_BYTES + j]
    }
    return createPoint(x, y)
    }

    public func checkPoint(point: ECPoint) {
    if (null == point || (this != point.getCurve()))        {
            throw new IllegalArgumentException("'point' must be non-null and on this curve") {
    }
    }

    public func checkPoints(points: Array<ECPoint>) {
    checkPoints(points, 0, points.size)
    }

    public func equals(other: ECCurve): Bool {
    return this == other            || (null != other                && getField().equals(other.getField())                && getA().toBigInteger().equals(other.getA().toBigInteger())                && getB().toBigInteger().equals(other.getB().toBigInteger()))
    }

    public func hashCode(): Int64 {
    return getField().hashCode()            ^ Integers.rotateLeft(getA().toBigInteger().hashCode(), 8)            ^ Integers.rotateLeft(getB().toBigInteger().hashCode(), 16)
    }

    public func getQ(): BigInt {
    return getField().getCharacteristic()
    }

    public func isValidFieldElement(x: BigInt): Bool {
    return x != null && x.sign() >= 0 && x.compareTo(this.getQ()) < 0
    }

    public func randomFieldElement(r: SecureRandom): ECFieldElement {
    // * NOTE: BigInteger comparisons in the rejection sampling are not constant-time, so we
             * use the product of two independent elements to mitigate side-channels.
    // BigInteger p = this.getQ();
    let fe1: ECFieldElement = this.fromBigInteger(implRandomFieldElement(r, p))
    let fe2: ECFieldElement = this.fromBigInteger(implRandomFieldElement(r, p))
    return fe1 * fe2
    }

    public func randomFieldElementMult(r: SecureRandom): ECFieldElement {
    // * NOTE: BigInteger comparisons in the rejection sampling are not constant-time, so we
             * use the product of two independent elements to mitigate side-channels.
    // BigInteger p = this.getQ();
    let fe1: ECFieldElement = this.fromBigInteger(implRandomFieldElementMult(r, p))
    let fe2: ECFieldElement = this.fromBigInteger(implRandomFieldElementMult(r, p))
    return fe1 * fe2
    }

    public func decompressPoint(yTilde: Int64, X1: BigInt): ECPoint {
    let x: ECFieldElement = this.fromBigInteger(X1)
    let rhs: ECFieldElement = x.square().add(this.a).multiply(x).add(this.b)
    let y: ECFieldElement = rhs.sqrt()
    // * If y is not a square, then we haven't got a point on the curve
    // if (y == null)            {
                throw new IllegalArgumentException("Invalid point compression");
            }
    if (y.testBitZero() != (yTilde == 1))            {
                // Use the other root
                y = y.negate() {
    }
    return this.createRawPoint(x, y)
    }

    static public func implRandomFieldElement(r: SecureRandom, p: BigInt): BigInt {
    var x: BigInt
    while (true) {
        x = BigIntegers.createRandomBigInteger(p.bitLength(), r)
        if (!(x.compareTo(p) >= 0)) {
            break
        }
    }
    return x
    }

    static public func implRandomFieldElementMult(r: SecureRandom, p: BigInt): BigInt {
    var x: BigInt
    while (true) {
        x = BigIntegers.createRandomBigInteger(p.bitLength(), r)
        if (!(x.sign() <= 0 || x.compareTo(p) >= 0)) {
            break
        }
    }
    return x
    }

    public func cloneCurve(): ECCurve {
    return Fp(this.q, this.r, this.a, this.b, this.order, this.cofactor)
    }

    public func getFieldSize(): Int64 {
    return q.bitLength()
    }

    public func fromBigInteger(x: BigInt): ECFieldElement {
    if (x == null || x.sign() < 0 || x.compareTo(q) >= 0)            {
                throw new IllegalArgumentException("x value invalid for Fp field element") {
    }
    return new ECFieldElement.Fp(this.q, this.r, x)
    }

    public func createRawPoint(x: ECFieldElement, y: ECFieldElement): ECPoint {
    return new ECPoint.Fp(this, x, y)
    }

    public func getInfinity(): ECPoint {
    return infinity
    }

    static public func inverse(m: Int64, ks: Array<Int64>, x: BigInt): BigInt {
    return new LongArray(x).modInverse(m, ks).toBigInteger()
    }

    static public func buildField(m: Int64, k1: Int64, k2: Int64, k3: Int64): FiniteField {
    if (m > Properties.asInteger("org.bouncycastle.ec.max_f2m_field_size", 1142))  // twice 571            {
                throw new IllegalArgumentException("field size out of range: " + m) {
    }
    let exponents: Array<Int64> = (k2 | k3) == 0                ? new int[]{ 0, k1, m }
    : new int[]{ 0, k1, k2, k3, m }
    return FiniteFields.getBinaryExtensionField(exponents)
    }

    public func solveQuadraticEquation(beta: ECFieldElement): ECFieldElement {
    ECFieldElement.AbstractF2m betaF2m = (ECFieldElement.AbstractF2m)beta
    let fastTrace: Bool = betaF2m.hasFastTrace()
    if (fastTrace && 0 != betaF2m.trace()) {
        return null
    }
    let m: Int64 = this.getFieldSize()
    // For odd m, use the half-trace
    dd m, use the half-trace             if (0 != (m & 1))            {
                ECFieldElement r = betaF2m.halfTrace();
                if (fastTrace || r.square().add(r).add(beta).isZero())
                {
                    return r;
                }
                return null;
            }
    if (beta.isZero()) {
        return beta
    }
    ECFieldElement gamma, z, zeroElement = this.fromBigInteger(ECConstants.ZERO)
    let rand: Random = Random()
    while (true) {
        let t: ECFieldElement = this.fromBigInteger(BigInt(m, rand))
        z = zeroElement
        let w: ECFieldElement = beta
        for (i in 0..m) {
            let w2: ECFieldElement = w.square()
            z = z.square().add(w2 * t)
            w = w2.append(beta)
        }
        if (!w.isZero()) {
            return null
        }
        gamma = z.square().add(z)
        if (!(gamma.isZero())) {
            break
        }
    }
    return z
    }

    public func isKoblitz(): Bool {
    return this.order != null && this.cofactor != null && this.b.isOne() && (this.a.isZero() || this.a.isOne())
    }

    public func getM(): Int64 {
    return m
    }

    public func isTrinomial(): Bool {
    return k2 == 0 && k3 == 0
    }

    public func getK1(): Int64 {
    return k1
    }

    public func getK2(): Int64 {
    return k2
    }

    public func getK3(): Int64 {
    return k3
    }

}
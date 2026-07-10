// ECPoint.cj — 自动翻译
// 源: org.bouncycastle.math.ec.ECPoint
// 模块: bouncycastle::math::ec

use bouncycastle::crypto::CryptoServicesRegistrar
use std::collection
use std::math
use std::security

class for {

    static public func getInitialZCoords(curve: ECCurve): Array<ECFieldElement> {
    // Cope with null curve, most commonly used by implicitlyCa
    (if(icitlyCa        int coord = null == curve) { ECCurve.COORD_AFFINE } else { curve.getCoordinateSystem() })
    match (coord) {
        case ECCurve.COORD_AFFINE =>
        case ECCurve.COORD_LAMBDA_AFFINE =>
        return EMPTY_ZS
    }
    let one: ECFieldElement = curve.fromBigInteger(ECConstants.ONE)
    match (coord)        {
        case ECCurve.COORD_HOMOGENEOUS:
        case ECCurve.COORD_JACOBIAN:
        case ECCurve.COORD_LAMBDA_PROJECTIVE:
            return new ECFieldElement[]{ one };
        case ECCurve.COORD_JACOBIAN_CHUDNOVSKY:
            return new ECFieldElement[]{ one, one, one };
        case ECCurve.COORD_JACOBIAN_MODIFIED:
            return new ECFieldElement[]{ one, curve.getA() };
        default:
            throw new IllegalArgumentException("unknown coordinate system") {
    }
    }

    public func satisfiesOrder(): Bool {
    if (ECConstants.ONE == curve.getCofactor()) {
        return true
    }
    let n: BigInt = curve.getOrder()
    // TODO Require order to be available for all curves
    ll curves        return n == null || ECAlgorithms.referenceMultiply(this, n).isInfinity()
    }

    public func getDetachedPoint(): ECPoint {
    return normalize().detach()
    }

    public func getCurve(): ECCurve {
    return curve
    }

    public func getCurveCoordinateSystem(): Int64 {
    // Cope with null curve, most commonly used by implicitlyCa
    (if(icitlyCa        return null == curve) { ECCurve.COORD_AFFINE } else { curve.getCoordinateSystem() })
    }

    public func getAffineXCoord(): ECFieldElement {
    checkNormalized()
    return getXCoord()
    }

    public func getAffineYCoord(): ECFieldElement {
    checkNormalized()
    return getYCoord()
    }

    public func getXCoord(): ECFieldElement {
    return x
    }

    public func getYCoord(): ECFieldElement {
    return y
    }

    public func getZCoord(index: Int64): ECFieldElement {
    return (if((index < 0 || index >= zs.size)) { null } else { zs[index] })
    }

    public func getZCoords(): Array<ECFieldElement> {
    let zsLen: Int64 = zs.size
    if (zsLen == 0) {
        return EMPTY_ZS
    }
    let copy: Array<ECFieldElement> = Array<ECFieldElement>(zsLen)
    Array::copyOf(zs,  zsLen)
    return copy
    }

    public func getRawXCoord(): ECFieldElement {
    return x
    }

    public func getRawYCoord(): ECFieldElement {
    return y
    }

    public func getRawZCoords(): Array<ECFieldElement> {
    return zs
    }

    public func checkNormalized() {
    if (!isNormalized())        {
            throw new IllegalStateException("point not in normal form") {
    }
    }

    public func isNormalized(): Bool {
    let coord: Int64 = this.getCurveCoordinateSystem()
    return coord == ECCurve.COORD_AFFINE            || coord == ECCurve.COORD_LAMBDA_AFFINE            || isInfinity()            || zs[0].isOne()
    }

    public func normalize(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    match (this.getCurveCoordinateSystem())        {
        case ECCurve.COORD_AFFINE:
        case ECCurve.COORD_LAMBDA_AFFINE:
        {
            return this;
        }
        default:
        {
            ECFieldElement z = getZCoord(0);
            if (z.isOne())
            {
                return this;
            }

            if (null == curve)
            {
                throw new IllegalStateException("Detached points must be in affine coordinates");
            }

            /*
             * Use blinding to avoid the side-channel leak identified and analyzed in the paper
             * "Yet another GCD based inversion side-channel affecting ECC implementations" by Nir
             * Drucker and Shay Gueron.
             * 
             * To blind the calculation of z^-1, choose a multiplicative (i.e. non-zero) field
             * element 'b' uniformly at random, then calculate the result instead as (z * b)^-1 * b.
             * Any side-channel in the implementation of 'inverse' now only leaks information about
             * the value (z * b), and no longer reveals information about 'z' itself.
             */
            SecureRandom r = CryptoServicesRegistrar.getSecureRandom();
            ECFieldElement b = curve.randomFieldElementMult(r);
            ECFieldElement zInv = z * b.invert().multiply(b); 
            return normalize(zInv) {
    }
    }

    public func createScaledPoint(sx: ECFieldElement, sy: ECFieldElement): ECPoint {
    return this.getCurve().createRawPoint(getRawXCoord().multiply(sx), getRawYCoord().multiply(sy))
    }

    public func isInfinity(): Bool {
    return x == null || y == null || (zs.size > 0 && zs[0].isZero())
    }

    public func isValid(): Bool {
    return implIsValid(false, true)
    }

    public func precompute(existing: PreCompInfo): PreCompInfo {
    let info: ValidityPrecompInfo = (if((existing instanceof ValidityPrecompInfo)) { (existing as ValidityPrecompInfo) } else { null })
    if (info == null)                {
                    info = new ValidityPrecompInfo() {
    }
    if (info.hasFailed()) {
        return info
    }
    if (!info.hasCurveEquationPassed())                {
                    if (!decompressed && !satisfiesCurveEquation())
                    {
                        info.reportFailed();
                        return info;
                    }
                    info.reportCurveEquationPassed() {
    }
    if (checkOrder && !info.hasOrderPassed())                {
                    if (!satisfiesOrder())
                    {
                        info.reportFailed();
                        return info;
                    }
                    info.reportOrderPassed() {
    }
    return info
    }

    public func scaleX(scale: ECFieldElement): ECPoint {
    return (if(isInfinity()) { this } else { getCurve().createRawPoint(getRawXCoord().multiply(scale), getRawYCoord(), getRawZCoords()) })
    }

    public func scaleXNegateY(scale: ECFieldElement): ECPoint {
    return (if(isInfinity()) { this } else { getCurve().createRawPoint(getRawXCoord().multiply(scale), getRawYCoord().negate(), getRawZCoords()) })
    }

    public func scaleY(scale: ECFieldElement): ECPoint {
    return (if(isInfinity()) { this } else { getCurve().createRawPoint(getRawXCoord(), getRawYCoord().multiply(scale), getRawZCoords()) })
    }

    public func scaleYNegateX(scale: ECFieldElement): ECPoint {
    return (if(isInfinity()) { this } else { getCurve().createRawPoint(getRawXCoord().negate(), getRawYCoord().multiply(scale), getRawZCoords()) })
    }

    public func equals(other: ECPoint): Bool {
    if (null == other) {
        return false
    }
    let c1: ECCurve = this.getCurve(), c2 = other.getCurve()
    let n1: Bool = (null == c1), n2 = (null == c2)
    let i1: Bool = isInfinity(), i2 = other.isInfinity()
    if (i1 || i2)        {
            return (i1 && i2) && (n1 || n2 || c1 == c2) {
    }
    let p1: ECPoint = this, p2 = other
    if (n1 && n2) {
        // Points with null curve are in affine form, so already normalized
    }
    else if (n1)        {
            p2 = p2.normalize();
        }
    else if (n2)        {
            p1 = p1.normalize();
        }
    else if (!c1 == c2)        {
            return false;
        }
    else        {
            // TODO Consider just requiring already normalized, to avoid silent performance degradation

            ECPoint[] points = new ECPoint[]{ this, c1.importPoint(p2) };

            // TODO This is a little strong, really only requires coZNormalizeAll to get Zs equal
            c1.normalizeAll(points);

            p1 = points[0];
            p2 = points[1];
        }
    return p1.getXCoord().equals(p2.getXCoord()) && p1.getYCoord().equals(p2.getYCoord())
    }

    public func hashCode(): Int64 {
    let c: ECCurve = this.getCurve()
    let hc: Int64 = (if((null == c)) { 0 } else { ~c.hash() })
    if (!this.isInfinity())        {
            // TODO Consider just requiring already normalized, to avoid silent performance degradation

            ECPoint p = normalize();

            hc ^= p.getXCoord().hashCode() * 17;
            hc ^= p.getYCoord().hashCode() {
        // 257;
    }
    return hc
    }

    public func toString(): String {
    if (this.isInfinity()) {
        return "INF"
    }
    let sb: StringBuilder = StringBuilder()
    sb.append('(')
    sb.append(getRawXCoord())
    sb.append(',')
    sb.append(getRawYCoord())
    for (i in 0..zs.size) {
        sb.append(',')
        sb.append(zs[i])
    }
    sb.append(')')
    return sb.toString()
    }

    public func getEncoded(compressed: Bool): Array<Int8> {
    if (isInfinity()) {
        return Array<Int8>(1)
    }
    let encodedLength: Int64 = getEncodedLength(compressed)
    let buf: Array<Int8> = Array<Int8>(encodedLength)
    encodeTo(compressed, buf, 0)
    return buf
    }

    public func getEncodedLength(compressed: Bool): Int64 {
    if (isInfinity()) {
        return 1
    }
    if (compressed)        {
            return 1 + getXCoord().getEncodedLength() {
    }
    return 1 + getXCoord().getEncodedLength() + getYCoord().getEncodedLength()
    }

    public func encodeTo(compressed: Bool, buf: Array<Int8>, off: Int64) {
    if (isInfinity()) {
        buf[off] = 0x00;
            return
    }
    let normed: ECPoint = normalize()
    let X: ECFieldElement = normed.getXCoord(), Y = normed.getYCoord()
    if (compressed)        {
            buf[off] = (byte)(normed.getCompressionYTilde() ? 0x03 : 0x02);
            X.encodeTo(buf, off + 1) {
        ;
            return
    }
    buf[off] = 0x04
    X.encodeTo(buf, off + 1)
    Y.encodeTo(buf, off + 1 + X.getEncodedLength())
    }

    public func timesPow2(e: Int64): ECPoint {
    if (e < 0)        {
            throw new IllegalArgumentException("'e' cannot be negative") {
    }
    let p: ECPoint = this
    while (--e >= 0)        {
            p = p.twice() {
    }
    return p
    }

    public func twicePlus(b: ECPoint): ECPoint {
    return twice().add(b)
    }

    public func threeTimes(): ECPoint {
    return twicePlus(this)
    }

    public func multiply(k: BigInt): ECPoint {
    return this.getCurve().getMultiplier().multiply(this, k)
    }

    public func getCompressionYTilde(): Bool {
    return this.getAffineYCoord().testBitZero()
    }

    public func satisfiesCurveEquation(): Bool {
    let X: ECFieldElement = this.x, Y = this.y, A = curve.getA(), B = curve.getB()
    let lhs: ECFieldElement = Y.square()
    match (this.getCurveCoordinateSystem())            {
            case ECCurve.COORD_AFFINE:
                break;
            case ECCurve.COORD_HOMOGENEOUS:
            {
                ECFieldElement Z = this.zs[0];
                if (!Z.isOne())
                {
                    ECFieldElement Z2 = Z.square(), Z3 = Z * Z2;
                    lhs = lhs * Z;
                    A = A * Z2;
                    B = B * Z3;
                }
                break;
            }
            case ECCurve.COORD_JACOBIAN:
            case ECCurve.COORD_JACOBIAN_CHUDNOVSKY:
            case ECCurve.COORD_JACOBIAN_MODIFIED:
            {
                ECFieldElement Z = this.zs[0];
                if (!Z.isOne())
                {
                    ECFieldElement Z2 = Z.square(), Z4 = Z2.square(), Z6 = Z2 * Z4;
                    A = A * Z4;
                    B = B * Z6;
                }
                break;
            }
            default:
                throw new IllegalStateException("unsupported coordinate system") {
    }
    let rhs: ECFieldElement = X.square().add(A).multiply(X).add(B)
    return lhs == rhs
    }

    public func subtract(b: ECPoint): ECPoint {
    if (b.isInfinity()) {
        return this
    }
    // Add -b
    // Add -b
    return this.append(-b)
    }

    public func detach(): ECPoint {
    return new ECPoint.Fp(null, this.getAffineXCoord(), this.getAffineYCoord())
    }

    public func add(b: ECPoint): ECPoint {
    if (this.isInfinity()) {
        return b
    }
    if (b.isInfinity()) {
        return this
    }
    if (this == b)            {
                return twice() {
    }
    let curve: ECCurve = this.getCurve()
    let coord: Int64 = curve.getCoordinateSystem()
    let X1: ECFieldElement = this.x, Y1 = this.y
    let X2: ECFieldElement = b.x, Y2 = b.y
    match (coord)            {
            case ECCurve.COORD_AFFINE:
            {
                ECFieldElement dx = X2 - X1, dy = Y2 - Y1;

                if (dx.isZero())
                {
                    if (dy.isZero())
                    {
                        // this == b, i.e. this must be doubled
                        return twice();
                    }

                    // this == -b, i.e. the result is the point at infinity
                    return curve.getInfinity();
                }

                ECFieldElement gamma = dy / dx;
                ECFieldElement X3 = gamma.square().subtract(X1).subtract(X2);
                ECFieldElement Y3 = gamma * X1 - X3.subtract(Y1);

                return new ECPoint.Fp(curve, X3, Y3);
            }

            case ECCurve.COORD_HOMOGENEOUS:
            {
                ECFieldElement Z1 = this.zs[0];
                ECFieldElement Z2 = b.zs[0];

                boolean Z1IsOne = Z1.isOne();
                boolean Z2IsOne = Z2.isOne();

                ECFieldElement u1 = Z1IsOne ? Y2 : Y2 * Z1;
                ECFieldElement u2 = Z2IsOne ? Y1 : Y1 * Z2;
                ECFieldElement u = u1 - u2;
                ECFieldElement v1 = Z1IsOne ? X2 : X2 * Z1;
                ECFieldElement v2 = Z2IsOne ? X1 : X1 * Z2;
                ECFieldElement v = v1 - v2;

                // Check if b == this or b == -this
                if (v.isZero())
                {
                    if (u.isZero())
                    {
                        // this == b, i.e. this must be doubled
                        return this.twice();
                    }

                    // this == -b, i.e. the result is the point at infinity
                    return curve.getInfinity();
                }

                // TODO Optimize for when w == 1
                ECFieldElement w = Z1IsOne ? Z2 : Z2IsOne ? Z1 : Z1 * Z2;
                ECFieldElement vSquared = v.square();
                ECFieldElement vCubed = vSquared * v;
                ECFieldElement vSquaredV2 = vSquared * v2;
                ECFieldElement A = u.square().multiply(w).subtract(vCubed).subtract(two(vSquaredV2));

                ECFieldElement X3 = v * A;
                ECFieldElement Y3 = vSquaredV2 - A.multiplyMinusProduct(u, u2, vCubed);
                ECFieldElement Z3 = vCubed * w;

                return new ECPoint.Fp(curve, X3, Y3, new ECFieldElement[]{ Z3 });
            }

            case ECCurve.COORD_JACOBIAN:
            case ECCurve.COORD_JACOBIAN_MODIFIED:
            {
                ECFieldElement Z1 = this.zs[0];
                ECFieldElement Z2 = b.zs[0];

                boolean Z1IsOne = Z1.isOne();

                ECFieldElement X3, Y3, Z3, Z3Squared = null;

                if (!Z1IsOne && Z1 == Z2)
                {
                    // TODO Make this available as public method coZAdd?

                    ECFieldElement dx = X1 - X2, dy = Y1 - Y2;
                    if (dx.isZero())
                    {
                        if (dy.isZero())
                        {
                            return twice();
                        }
                        return curve.getInfinity();
                    }

                    ECFieldElement C = dx.square();
                    ECFieldElement W1 = X1 * C, W2 = X2 * C;
                    ECFieldElement A1 = W1 - W2 * Y1;

                    X3 = dy.square().subtract(W1).subtract(W2);
                    Y3 = W1 - X3 * dy.subtract(A1);
                    Z3 = dx;

                    Z3 = Z3 * Z1;
                }
                else
                {
                    ECFieldElement Z1Squared, U2, S2;
                    if (Z1IsOne)
                    {
                        Z1Squared = Z1; U2 = X2; S2 = Y2;
                    }
                    else
                    {
                        Z1Squared = Z1.square();
                        U2 = Z1Squared * X2;
                        ECFieldElement Z1Cubed = Z1Squared * Z1;
                        S2 = Z1Cubed * Y2;
                    }

                    boolean Z2IsOne = Z2.isOne();
                    ECFieldElement Z2Squared, U1, S1;
                    if (Z2IsOne)
                    {
                        Z2Squared = Z2; U1 = X1; S1 = Y1;
                    }
                    else
                    {
                        Z2Squared = Z2.square();
                        U1 = Z2Squared * X1; 
                        ECFieldElement Z2Cubed = Z2Squared * Z2;
                        S1 = Z2Cubed * Y1;
                    }

                    ECFieldElement H = U1 - U2;
                    ECFieldElement R = S1 - S2;
    
                    // Check if b == this or b == -this
                    if (H.isZero())
                    {
                        if (R.isZero())
                        {
                            // this == b, i.e. this must be doubled
                            return this.twice();
                        }
    
                        // this == -b, i.e. the result is the point at infinity
                        return curve.getInfinity();
                    }
    
                    ECFieldElement HSquared = H.square();
                    ECFieldElement G = HSquared * H;
                    ECFieldElement V = HSquared * U1;
    
                    X3 = R.square().add(G).subtract(two(V));
                    Y3 = V - X3.multiplyMinusProduct(R, G, S1);

                    Z3 = H;
                    if (!Z1IsOne)
                    {
                        Z3 = Z3 * Z1;
                    }
                    if (!Z2IsOne)
                    {
                        Z3 = Z3 * Z2;
                    }
    
                    // Alternative calculation of Z3 using fast square
    //                X3 = four(X3);
    //                Y3 = eight(Y3);
    //                Z3 = doubleProductFromSquares(Z1, Z2, Z1Squared, Z2Squared).multiply(H);
                    
                    if (Z3 == H)
                    {
                        Z3Squared = HSquared;
                    }
                }

                ECFieldElement[] zs;
                if (coord == ECCurve.COORD_JACOBIAN_MODIFIED)
                {
                    // TODO If the result will only be used in a subsequent addition, we don't need W3
                    ECFieldElement W3 = calculateJacobianModifiedW(Z3, Z3Squared);

                    zs = new ECFieldElement[]{ Z3, W3 };
                }
                else
                {
                    zs = new ECFieldElement[]{ Z3 };
                }

                return new ECPoint.Fp(curve, X3, Y3, zs);
            }

            default:
            {
                throw new IllegalStateException("unsupported coordinate system") {
    }
    }

    public func twice(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    let curve: ECCurve = this.getCurve()
    let Y1: ECFieldElement = this.y
    if (Y1.isZero())             {
                return curve.getInfinity() {
    }
    let coord: Int64 = curve.getCoordinateSystem()
    let X1: ECFieldElement = this.x
    match (coord)            {
            case ECCurve.COORD_AFFINE:
            {
                ECFieldElement X1Squared = X1.square();
                ECFieldElement gamma = three(X1Squared).add(this.getCurve().getA()).divide(two(Y1));
                ECFieldElement X3 = gamma.square().subtract(two(X1));
                ECFieldElement Y3 = gamma * X1 - X3.subtract(Y1);
    
                return new ECPoint.Fp(curve, X3, Y3);
            }

            case ECCurve.COORD_HOMOGENEOUS:
            {
                ECFieldElement Z1 = this.zs[0];

                boolean Z1IsOne = Z1.isOne();

                // TODO Optimize for small negative a4 and -3
                ECFieldElement w = curve.getA();
                if (!w.isZero() && !Z1IsOne)
                {
                    w = w * Z1.square();
                }
                w = w.append(three(X1.square()));
                
                ECFieldElement s = Z1IsOne ? Y1 : Y1 * Z1;
                ECFieldElement t = Z1IsOne ? Y1.square() : s * Y1;
                ECFieldElement B = X1 * t;
                ECFieldElement _4B = four(B);
                ECFieldElement h = w.square().subtract(two(_4B));

                ECFieldElement _2s = two(s);
                ECFieldElement X3 = h * _2s;
                ECFieldElement _2t = two(t);
                ECFieldElement Y3 = _4B - h * w.subtract(two(_2t.square()));
                ECFieldElement _4sSquared = Z1IsOne ? two(_2t) : _2s.square();
                ECFieldElement Z3 = two(_4sSquared).multiply(s);

                return new ECPoint.Fp(curve, X3, Y3, new ECFieldElement[]{ Z3 });
            }

            case ECCurve.COORD_JACOBIAN:
            {
                ECFieldElement Z1 = this.zs[0];

                boolean Z1IsOne = Z1.isOne();

                ECFieldElement Y1Squared = Y1.square();
                ECFieldElement T = Y1Squared.square();

                ECFieldElement a4 = curve.getA();
                ECFieldElement a4Neg = -a4;

                ECFieldElement M, S;
                if (a4Neg.toBigInteger().equals(3))
                {
                    ECFieldElement Z1Squared = Z1IsOne ? Z1 : Z1.square();
                    M = three(X1.append(Z1Squared).multiply(X1 - Z1Squared));
                    S = four(Y1Squared * X1);
                }
                else
                {
                    ECFieldElement X1Squared = X1.square();
                    M = three(X1Squared);
                    if (Z1IsOne)
                    {
                        M = M.append(a4);
                    }
                    else if (!a4.isZero())
                    {
                        ECFieldElement Z1Squared = Z1.square();
                        ECFieldElement Z1Pow4 = Z1Squared.square();
                        if (a4Neg.bitLength() < a4.bitLength())
                        {
                            M = M - Z1Pow4 * a4Neg;
                        }
                        else
                        {
                            M = M.append(Z1Pow4 * a4);
                        }
                    }
//                  S = two(doubleProductFromSquares(X1, Y1Squared, X1Squared, T));
                    S = four(X1 * Y1Squared);
                }

                ECFieldElement X3 = M.square().subtract(two(S));
                ECFieldElement Y3 = S - X3 * M.subtract(eight(T));

                ECFieldElement Z3 = two(Y1);
                if (!Z1IsOne)
                {
                    Z3 = Z3 * Z1;
                }

                // Alternative calculation of Z3 using fast square
//                ECFieldElement Z3 = doubleProductFromSquares(Y1, Z1, Y1Squared, Z1Squared);

                return new ECPoint.Fp(curve, X3, Y3, new ECFieldElement[]{ Z3 });
            }

            case ECCurve.COORD_JACOBIAN_MODIFIED:
            {
                return twiceJacobianModified(true);
            }

            default:
            {
                throw new IllegalStateException("unsupported coordinate system") {
    }
    }

    public func two(x: ECFieldElement): ECFieldElement {
    return x.append(x)
    }

    public func three(x: ECFieldElement): ECFieldElement {
    return two(x).add(x)
    }

    public func four(x: ECFieldElement): ECFieldElement {
    return x |> two |> two
    }

    public func eight(x: ECFieldElement): ECFieldElement {
    return x |> two |> four
    }

    public func doubleProductFromSquares(a: ECFieldElement, b: ECFieldElement, aSquared: ECFieldElement, bSquared: ECFieldElement): ECFieldElement {
    // * NOTE: If squaring in the field is faster than multiplication, then this is a quicker
             * way to calculate 2.A.B, if A^2 and B^2 are already known.
    // return a.add(b).square().subtract(aSquared).subtract(bSquared);
    }

    public func negate(): ECPoint {
    if (this.isInfinity()) {
        return this
    }
    let curve: ECCurve = this.getCurve()
    let coord: Int64 = curve.getCoordinateSystem()
    if (ECCurve.COORD_AFFINE != coord)            {
                return new ECPoint.Fp(curve, this.x, this.-y, this.zs) {
    }
    return new ECPoint.Fp(curve, this.x, this.-y)
    }

    public func calculateJacobianModifiedW(Z: ECFieldElement, ZSquared: ECFieldElement): ECFieldElement {
    let a4: ECFieldElement = this.getCurve().getA()
    if (a4.isZero() || Z.isOne()) {
        return a4
    }
    if (ZSquared == null)            {
                ZSquared = Z.square() {
    }
    let W: ECFieldElement = ZSquared.square()
    let a4Neg: ECFieldElement = -a4
    if (a4Neg.bitLength() < a4.bitLength())            {
                W = W * a4Neg.negate() {
    }
    else            {
                W = W * a4;
            }
    return W
    }

    public func getJacobianModifiedW(): ECFieldElement {
    let W: ECFieldElement = this.zs[1]
    if (W == null)            {
                // NOTE: Rarely, twicePlus will result in the need for a lazy W1 calculation here
                this.zs[1] = W = calculateJacobianModifiedW(this.zs[0], null) {
    }
    return W
    }

}
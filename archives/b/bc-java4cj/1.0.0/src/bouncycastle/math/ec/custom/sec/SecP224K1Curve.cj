// SecP224K1Curve.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP224K1Curve
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::AbstractECLookupTable
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECLookupTable
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::raw::Nat224
use bouncycastle::util::encoders::Hex
use std::math
use std::security

class SecP224K1Curve {

    public func cloneCurve(): ECCurve {
    return SecP224K1Curve()
    }

    public func supportsCoordinateSystem(coord: Int64): Bool {
    match (coord) {
        case COORD_JACOBIAN =>
        return true
    }
    }

    public func getQ(): BigInt {
    return q
    }

    public func getFieldElementEncodingLength(): Int64 {
    return 28
    }

    public func getFieldSize(): Int64 {
    return 224
    }

    public func fromBigInteger(x: BigInt): ECFieldElement {
    return SecP224K1FieldElement(x)
    }

    public func createRawPoint(x: ECFieldElement, y: ECFieldElement): ECPoint {
    return SecP224K1Point(this, x, y, SECP224K1_AFFINE_ZS)
    }

    public func getInfinity(): ECPoint {
    return infinity
    }

    public func createCacheSafeLookupTable(points: Array<ECPoint>, off: Int64, len: final int): ECLookupTable {
    final int FE_INTS = 7
    final int[] table = new int[len * FE_INTS * 2]
    {
            int pos = 0;
            for (int i = 0; i < len; ++i)
            {
                ECPoint p = points[off + i];
                Nat224.copy(((SecP224K1FieldElement)p.getRawXCoord()).x, 0, table, pos); pos += FE_INTS;
                Nat224.copy(((SecP224K1FieldElement)p.getRawYCoord()).x, 0, table, pos); pos += FE_INTS;
            }
        }
    return new AbstractECLookupTable()        {
            public int getSize()
            {
                return len;
            }

            public ECPoint lookup(int index)
            {
                int[] x = Nat224.create(), y = Nat224.create();
                int pos = 0;

                for (int i = 0; i < len; ++i)
                {
                    int MASK = ((i ^ index) - 1) >> 31;

                    for (int j = 0; j < FE_INTS; ++j)
                    {
                        x[j] ^= table[pos + j] & MASK;
                        y[j] ^= table[pos + FE_INTS + j] & MASK;
                    }

                    pos += (FE_INTS * 2);
                }

                return createPoint(x, y);
            }

            public ECPoint lookupVar(int index)
            {
                int[] x = Nat224.create(), y = Nat224.create();
                int pos = 0;

                for (int i = 0; i < len; ++i)
                {
                    int MASK = ((i ^ index) - 1) >> 31;

                    for (int j = 0; j < FE_INTS; ++j)
                    {
                        x[j] ^= table[pos + j] & MASK;
                        y[j] ^= table[pos + FE_INTS + j] & MASK;
                    }

                    pos += (FE_INTS * 2);
                }

                return createPoint(x, y);
            }

            private ECPoint createPoint(int[] x, int[] y)
            {
                return createRawPoint(new SecP224K1FieldElement(x), new SecP224K1FieldElement(y));
            }
        }
    }

    public func getSize(): Int64 {
    return len
    }

    public func lookup(index: Int64): ECPoint {
    let x: Array<Int64> = Nat224.create(), y = Nat224.create()
    let pos: Int64 = 0
    for (i in 0..len) {
        let MASK: Int64 = ((i ^ index) - 1) >> 31
        for (j in 0..FE_INTS) {
            x[j] ^= table[pos + j] & MASK
            y[j] ^= table[pos + FE_INTS + j] & MASK
        }
        pos += (FE_INTS * 2)
    }
    return createPoint(x, y)
    }

    public func lookupVar(index: Int64): ECPoint {
    let x: Array<Int64> = Nat224.create(), y = Nat224.create()
    let pos: Int64 = 0
    for (i in 0..len) {
        let MASK: Int64 = ((i ^ index) - 1) >> 31
        for (j in 0..FE_INTS) {
            x[j] ^= table[pos + j] & MASK
            y[j] ^= table[pos + FE_INTS + j] & MASK
        }
        pos += (FE_INTS * 2)
    }
    return createPoint(x, y)
    }

    public func createPoint(x: Array<Int64>, y: Array<Int64>): ECPoint {
    return createRawPoint(new SecP224K1FieldElement(x), new SecP224K1FieldElement(y))
    }

    public func randomFieldElement(r: SecureRandom): ECFieldElement {
    let x: Array<Int64> = Nat224.create()
    SecP224K1Field.random(r, x)
    return SecP224K1FieldElement(x)
    }

    public func randomFieldElementMult(r: SecureRandom): ECFieldElement {
    let x: Array<Int64> = Nat224.create()
    SecP224K1Field.randomMult(r, x)
    return SecP224K1FieldElement(x)
    }

}
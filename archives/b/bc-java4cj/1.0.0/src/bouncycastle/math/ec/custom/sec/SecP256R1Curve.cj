// SecP256R1Curve.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecP256R1Curve
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::AbstractECLookupTable
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECLookupTable
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::raw::Nat256
use bouncycastle::util::encoders::Hex
use std::math
use std::security

class SecP256R1Curve {

    public func cloneCurve(): ECCurve {
    return SecP256R1Curve()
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
    return 32
    }

    public func getFieldSize(): Int64 {
    return 256
    }

    public func fromBigInteger(x: BigInt): ECFieldElement {
    return SecP256R1FieldElement(x)
    }

    public func createRawPoint(x: ECFieldElement, y: ECFieldElement): ECPoint {
    return SecP256R1Point(this, x, y, SECP256R1_AFFINE_ZS)
    }

    public func getInfinity(): ECPoint {
    return infinity
    }

    public func createCacheSafeLookupTable(points: Array<ECPoint>, off: Int64, len: final int): ECLookupTable {
    final int FE_INTS = 8
    final int[] table = new int[len * FE_INTS * 2]
    {
            int pos = 0;
            for (int i = 0; i < len; ++i)
            {
                ECPoint p = points[off + i];
                Nat256.copy(((SecP256R1FieldElement)p.getRawXCoord()).x, 0, table, pos); pos += FE_INTS;
                Nat256.copy(((SecP256R1FieldElement)p.getRawYCoord()).x, 0, table, pos); pos += FE_INTS;
            }
        }
    return new AbstractECLookupTable()        {
            public int getSize()
            {
                return len;
            }

            public ECPoint lookup(int index)
            {
                int[] x = Nat256.create(), y = Nat256.create();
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
                int[] x = Nat256.create(), y = Nat256.create();
                int pos = index * FE_INTS * 2;

                for (int j = 0; j < FE_INTS; ++j)
                {
                    x[j] = table[pos + j];
                    y[j] = table[pos + FE_INTS + j];
                }

                return createPoint(x, y);
            }

            private ECPoint createPoint(int[] x, int[] y)
            {
                return createRawPoint(new SecP256R1FieldElement(x), new SecP256R1FieldElement(y));
            }
        }
    }

    public func getSize(): Int64 {
    return len
    }

    public func lookup(index: Int64): ECPoint {
    let x: Array<Int64> = Nat256.create(), y = Nat256.create()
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
    let x: Array<Int64> = Nat256.create(), y = Nat256.create()
    let pos: Int64 = index * FE_INTS * 2
    for (j in 0..FE_INTS) {
        x[j] = table[pos + j]
        y[j] = table[pos + FE_INTS + j]
    }
    return createPoint(x, y)
    }

    public func createPoint(x: Array<Int64>, y: Array<Int64>): ECPoint {
    return createRawPoint(new SecP256R1FieldElement(x), new SecP256R1FieldElement(y))
    }

    public func randomFieldElement(r: SecureRandom): ECFieldElement {
    let x: Array<Int64> = Nat256.create()
    SecP256R1Field.random(r, x)
    return SecP256R1FieldElement(x)
    }

    public func randomFieldElementMult(r: SecureRandom): ECFieldElement {
    let x: Array<Int64> = Nat256.create()
    SecP256R1Field.randomMult(r, x)
    return SecP256R1FieldElement(x)
    }

}
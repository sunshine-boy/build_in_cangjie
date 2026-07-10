// SecT131R2Curve.cj — 自动翻译
// 源: org.bouncycastle.math.ec.custom.sec.SecT131R2Curve
// 模块: bouncycastle::math::ec::custom::sec

use bouncycastle::math::ec::AbstractECLookupTable
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECCurve::AbstractF2m
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECLookupTable
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::raw::Nat192
use bouncycastle::util::encoders::Hex
use std::math

class SecT131R2Curve {

    public func cloneCurve(): ECCurve {
    return SecT131R2Curve()
    }

    public func supportsCoordinateSystem(coord: Int64): Bool {
    match (coord) {
        case COORD_LAMBDA_PROJECTIVE =>
        return true
    }
    }

    public func getFieldSize(): Int64 {
    return 131
    }

    public func fromBigInteger(x: BigInt): ECFieldElement {
    return SecT131FieldElement(x)
    }

    public func createRawPoint(x: ECFieldElement, y: ECFieldElement): ECPoint {
    return SecT131R2Point(this, x, y)
    }

    public func getInfinity(): ECPoint {
    return infinity
    }

    public func isKoblitz(): Bool {
    return false
    }

    public func getM(): Int64 {
    return 131
    }

    public func isTrinomial(): Bool {
    return false
    }

    public func getK1(): Int64 {
    return 2
    }

    public func getK2(): Int64 {
    return 3
    }

    public func getK3(): Int64 {
    return 8
    }

    public func createCacheSafeLookupTable(points: Array<ECPoint>, off: Int64, len: final int): ECLookupTable {
    final int FE_LONGS = 3
    final long[] table = new long[len * FE_LONGS * 2]
    {
            int pos = 0;
            for (int i = 0; i < len; ++i)
            {
                ECPoint p = points[off + i];
                Nat192.copy64(((SecT131FieldElement)p.getRawXCoord()).x, 0, table, pos); pos += FE_LONGS;
                Nat192.copy64(((SecT131FieldElement)p.getRawYCoord()).x, 0, table, pos); pos += FE_LONGS;
            }
        }
    return new AbstractECLookupTable()        {
            public int getSize()
            {
                return len;
            }

            public ECPoint lookup(int index)
            {
                long[] x = Nat192.create64(), y = Nat192.create64();
                int pos = 0;

                for (int i = 0; i < len; ++i)
                {
                    long MASK = ((i ^ index) - 1) >> 31;

                    for (int j = 0; j < FE_LONGS; ++j)
                    {
                        x[j] ^= table[pos + j] & MASK;
                        y[j] ^= table[pos + FE_LONGS + j] & MASK;
                    }

                    pos += (FE_LONGS * 2);
                }

                return createPoint(x, y);
            }

            public ECPoint lookupVar(int index)
            {
                long[] x = Nat192.create64(), y = Nat192.create64();
                int pos = index * FE_LONGS * 2;

                for (int j = 0; j < FE_LONGS; ++j)
                {
                    x[j] = table[pos + j];
                    y[j] = table[pos + FE_LONGS + j];
                }

                return createPoint(x, y);
            }

            private ECPoint createPoint(long[] x, long[] y)
            {
                return createRawPoint(new SecT131FieldElement(x), new SecT131FieldElement(y), SECT131R2_AFFINE_ZS);
            }
        }
    }

    public func getSize(): Int64 {
    return len
    }

    public func lookup(index: Int64): ECPoint {
    let x: Array<Int64> = Nat192.create64(), y = Nat192.create64()
    let pos: Int64 = 0
    for (i in 0..len) {
        let MASK: Int64 = ((i ^ index) - 1) >> 31
        for (j in 0..FE_LONGS) {
            x[j] ^= table[pos + j] & MASK
            y[j] ^= table[pos + FE_LONGS + j] & MASK
        }
        pos += (FE_LONGS * 2)
    }
    return createPoint(x, y)
    }

    public func lookupVar(index: Int64): ECPoint {
    let x: Array<Int64> = Nat192.create64(), y = Nat192.create64()
    let pos: Int64 = index * FE_LONGS * 2
    for (j in 0..FE_LONGS) {
        x[j] = table[pos + j]
        y[j] = table[pos + FE_LONGS + j]
    }
    return createPoint(x, y)
    }

    public func createPoint(x: Array<Int64>, y: Array<Int64>): ECPoint {
    return createRawPoint(new SecT131FieldElement(x), new SecT131FieldElement(y), SECT131R2_AFFINE_ZS)
    }

}
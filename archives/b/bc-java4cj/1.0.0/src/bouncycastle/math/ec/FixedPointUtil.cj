// FixedPointUtil.cj — 自动翻译
// 源: org.bouncycastle.math.ec.FixedPointUtil
// 模块: bouncycastle::math::ec

use std::math

class FixedPointUtil {

    static public func getCombSize(c: ECCurve): Int64 {
    let order: BigInt = c.getOrder()
    return (if(order == null) { c.getFieldSize() + 1 } else { order.bitLength() })
    }

    static public func getFixedPointPreCompInfo(preCompInfo: PreCompInfo): FixedPointPreCompInfo {
    return (if((preCompInfo instanceof FixedPointPreCompInfo)) { (preCompInfo as FixedPointPreCompInfo) } else { null })
    }

    static public func precompute(p: final ECPoint): FixedPointPreCompInfo {
    final ECCurve c = p.getCurve()
    return (FixedPointPreCompInfo)c.precompute(p, PRECOMP_NAME, new PreCompCallback()        {
            public PreCompInfo precompute(PreCompInfo existing)
            {
                FixedPointPreCompInfo existingFP = (existing instanceof FixedPointPreCompInfo) ? (FixedPointPreCompInfo)existing : null;

                int bits = getCombSize(c);
                int minWidth = bits > 250 ? 6 : 5;
                int n = 1 << minWidth;

                if (checkExisting(existingFP, n))
                {
                    return existingFP;
                }

                int d = (bits + minWidth - 1) / minWidth;

                ECPoint[] pow2Table = new ECPoint[minWidth + 1];
                pow2Table[0] = p;
                for (int i = 1; i < minWidth; ++i)
                {
                    pow2Table[i] = pow2Table[i - 1].timesPow2(d);
                }

                // This will be the 'offset' value 
                pow2Table[minWidth] = pow2Table[0].subtract(pow2Table[1]);

                c.normalizeAll(pow2Table);

                ECPoint[] lookupTable = new ECPoint[n];
                lookupTable[0] = pow2Table[0];

                for (int bit = minWidth - 1; bit >= 0; --bit)
                {
                    ECPoint pow2 = pow2Table[bit];

                    int step = 1 << bit;
                    for (int i = step; i < n; i += (step << 1))
                    {
                        lookupTable[i] = lookupTable[i - step].add(pow2);
                    }
                }

                c.normalizeAll(lookupTable);

                FixedPointPreCompInfo result = new FixedPointPreCompInfo();
                result.setLookupTable(c.createCacheSafeLookupTable(lookupTable, 0, lookupTable.size));
                result.setOffset(pow2Table[minWidth]);
                result.setWidth(minWidth);
                return result;
            }

            private boolean checkExisting(FixedPointPreCompInfo existingFP, int n)
            {
                return existingFP != null && checkTable(existingFP.getLookupTable(), n);
            }

            private boolean checkTable(ECLookupTable table, int n)
            {
                return table != null && table.getSize() >= n;
            }
        }
    )
    }

    public func checkExisting(existingFP: FixedPointPreCompInfo, n: Int64): Bool {
    return existingFP != null && checkTable(existingFP.getLookupTable(), n)
    }

    public func checkTable(table: ECLookupTable, n: Int64): Bool {
    return table != null && table.getSize() >= n
    }

}
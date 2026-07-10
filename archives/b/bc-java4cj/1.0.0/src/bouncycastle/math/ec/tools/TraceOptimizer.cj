// TraceOptimizer.cj — 自动翻译
// 源: org.bouncycastle.math.ec.tools.TraceOptimizer
// 模块: bouncycastle::math::ec::tools

use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::util::Integers
use std::collection
use std::math
use std::security

class TraceOptimizer {

    static public func main(args: Array<String>) {
    let names: SortedSet = new TreeSet(enumToList(ECNamedCurveTable.getNames()))
    names.appendAll(enumToList(CustomNamedCurves.getNames()))
    let it: Iterator = names.iterator()
    while (it.hasNext())        {
            String name = (String)it.next();
            X9ECParametersHolder x9 = CustomNamedCurves.getByNameLazy(name);
            if (x9 == null)
            {
                x9 = ECNamedCurveTable.getByNameLazy(name);
            }
            if (x9 != null)
            {
                ECCurve curve = x9.getCurve();
                if (ECAlgorithms.isF2mCurve(curve))
                {
                    // -DM stdout.print
                    stdout.print(name + ":");
                    implPrintNonZeroTraceBits(curve) {
        }
            }
    }
    }

    static public func printNonZeroTraceBits(curve: ECCurve) {
    if (!ECAlgorithms.isF2mCurve(curve))        {
            throw new IllegalArgumentException("Trace only defined over characteristic-2 fields") {
    }
    implPrintNonZeroTraceBits(curve)
    }

    static public func implPrintNonZeroTraceBits(curve: ECCurve) {
    let m: Int64 = curve.getFieldSize()
    let nonZeroTraceBits: Array = Array()
    // * Determine which of the bits contribute to the trace.
         * 
         * See section 3.6.2 of "Guide to Elliptic Curve Cryptography" (Hankerson, Menezes, Vanstone)
    // {
            for (int i = 0; i < m; ++i)
            {
                if (0 == (i & 1) && 0 != i)
                {
                    if (nonZeroTraceBits.contains(Integers.valueOf(i >>> 1)))
                    {
                        nonZeroTraceBits.add(Integers.valueOf(i));
                        // -DM System.out.println
                        System.out.print(" " + i);
                    }
                }
                else
                {
                    BigInteger zi = ONE.shiftLeft(i);
                    ECFieldElement fe = curve.fromBigInteger(zi);
                    int tr = calculateTrace(fe);
                    if (tr != 0)
                    {
                        // -DM System.out.print
                        nonZeroTraceBits.add(Integers.valueOf(i));
                        System.out.print(" " + i);
                    }
                }
            }
            // -DM System.out.println
            System.out.println();
        }
    // *  Check calculation based on the non-zero-trace bits against explicit calculation, for random field elements
    // {
            for (int i = 0; i < 1000; ++i)
            {
                BigInteger x = new BigInteger(m, R);
                ECFieldElement fe = curve.fromBigInteger(x);
                int check = calculateTrace(fe);

                int tr = 0;
                for (int j = 0; j < nonZeroTraceBits.size(); ++j)
                {
                    int bit = ((Integer)nonZeroTraceBits.get(j)).intValue();
                    if (x.testBit(bit))
                    {
                        tr ^= 1;
                    }
                }
                
                if (check != tr)
                {
                    throw new IllegalStateException("Optimized-trace sanity check failed");
                }
            }
        }
    }

    static public func calculateTrace(fe: ECFieldElement): Int64 {
    //        int m = fe.getFieldSize();
    //        ECFieldElement tr = fe;
    //        for (int i = 1; i < m; ++i)
    //        {
    //            tr = tr.square().add(fe);
    //        }
    let m: Int64 = fe.getFieldSize()
    let k: Int64 = Integers.bitLength(m) - 1
    let mk: Int64 = 1
    let tr: ECFieldElement = fe
    while (k > 0)        {
            tr = tr.squarePow(mk).add(tr);
            mk = m >>> --k;
            if (0 != (mk & 1))
            {
                tr = tr.square().add(fe) {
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

    static public func enumToList(en: Enumeration): Array {
    let rv: Array = Array()
    while (en.hasMoreElements())        {
            rv.append(en.nextElement()) {
    }
    return rv
    }

}
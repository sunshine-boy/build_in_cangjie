// F2mSqrtOptimizer.cj — 自动翻译
// 源: org.bouncycastle.math.ec.tools.F2mSqrtOptimizer
// 模块: bouncycastle::math::ec::tools

use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::util::Strings
use std::collection
use std::math

class F2mSqrtOptimizer {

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
                    // -DM stdout.println
                    stdout.print(name + ":");
                    implPrintRootZ(curve) {
        }
            }
    }
    }

    static public func printRootZ(curve: ECCurve) {
    if (!ECAlgorithms.isF2mCurve(curve))        {
            throw new IllegalArgumentException("Sqrt optimization only defined over characteristic-2 fields") {
    }
    implPrintRootZ(curve)
    }

    static public func implPrintRootZ(curve: ECCurve) {
    let z: ECFieldElement = curve.fromBigInteger(2)
    let rootZ: ECFieldElement = z.sqrt()
    // -DM System.out.println
    t.println        stdout.println(Strings.toUpperCase(rootZ.toBigInteger().toString(16)))
    if (!rootZ.square().equals(z))        {
            throw new IllegalStateException("Optimized-sqrt sanity check failed") {
    }
    }

    static public func enumToList(en: Enumeration): Array {
    let rv: Array = Array()
    while (en.hasMoreElements())        {
            rv.append(en.nextElement()) {
    }
    return rv
    }

}
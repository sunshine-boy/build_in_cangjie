// Targets.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.Targets
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class Targets {

    static public func getInstance(obj: Any): Targets {
    if (obj instanceof Targets)        {
            return (Targets) {
        obj
    }
    else if (obj != null)        {
            return new Targets(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getTargets(): Array<Target> {
    let targs: Array<Target> = Array<Target>(targets.size)
    let count: Int64 = 0
    var e = targets.getObjects()
    while (e.hasMoreElements()) {
        )
        )        {
            targs[count++] = Target.getInstance(e.nextElement(
    }
    return targs
    }

    public func toASN1Primitive(): ASN1Primitive {
    return targets
    }

}
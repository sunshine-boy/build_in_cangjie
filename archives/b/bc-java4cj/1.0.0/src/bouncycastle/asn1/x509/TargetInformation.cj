// TargetInformation.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.TargetInformation
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class TargetInformation {

    static public func getInstance(obj: Any): TargetInformation {
    if (obj instanceof TargetInformation)        {
            return (TargetInformation) {
        obj
    }
    else if (obj != null)        {
            return new TargetInformation(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getTargetsObjects(): Array<Targets> {
    let copy: Array<Targets> = Array<Targets>(targets.size)
    let count: Int64 = 0
    var e = targets.getObjects()
    while (e.hasMoreElements()) {
        )
        )        {
            copy[count++] = Targets.getInstance(e.nextElement(
    }
    return copy
    }

    public func toASN1Primitive(): ASN1Primitive {
    return targets
    }

}
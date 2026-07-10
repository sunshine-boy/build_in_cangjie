// CtlDelete.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.CtlDelete
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8

class CtlDelete {

    static public func cert(value: HashedId8): CtlDelete {
    return CtlDelete(cert, value)
    }

    static public func dc(value: DcDelete): CtlDelete {
    return CtlDelete(dc, value)
    }

    static public func getInstance(o: Any): CtlDelete {
    if (o instanceof CtlDelete)        {
            return (CtlDelete) {
        o
    }
    if (o != null)        {
            return new CtlDelete(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getCtlDelete(): ASN1Encodable {
    return ctlDelete
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, ctlDelete)
    }

}
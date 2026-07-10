// CtlEntry.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.CtlEntry
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class CtlEntry {

    static public func getInstance(o: Any): CtlEntry {
    if (o instanceof CtlEntry)        {
            return (CtlEntry) {
        o
    }
    if (o != null)        {
            return new CtlEntry(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    static public func rca(rca: RootCaEntry): CtlEntry {
    return CtlEntry(CtlEntry.rca, rca)
    }

    static public func ea(ea: EaEntry): CtlEntry {
    return CtlEntry(CtlEntry.ea, ea)
    }

    static public func aa(aa: AaEntry): CtlEntry {
    return CtlEntry(CtlEntry.aa, aa)
    }

    static public func dc(dc: DcEntry): CtlEntry {
    return CtlEntry(CtlEntry.dc, dc)
    }

    static public func tlm(tlm: TlmEntry): CtlEntry {
    return CtlEntry(CtlEntry.tlm, tlm)
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getCtlEntry(): ASN1Encodable {
    return ctlEntry
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, ctlEntry)
    }

}
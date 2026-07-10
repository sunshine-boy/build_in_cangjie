// CtlCommand.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.CtlCommand
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class CtlCommand {

    static public func getInstance(o: Any): CtlCommand {
    if (o instanceof CtlCommand)        {
            return (CtlCommand) {
        o
    }
    if (o != null)        {
            return new CtlCommand(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    static public func add(add: CtlEntry): CtlCommand {
    return CtlCommand(CtlCommand.add, add)
    }

    static public func delete(delete: CtlDelete): CtlCommand {
    return CtlCommand(CtlCommand.delete, delete)
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getCtlCommand(): ASN1Encodable {
    return ctlCommand
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, ctlCommand)
    }

}
// SequenceOfCtlCommand.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.SequenceOfCtlCommand
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class SequenceOfCtlCommand {

    static public func builder(): Builder {
    return Builder()
    }

    static public func getInstance(o: Any): SequenceOfCtlCommand {
    if (o instanceof SequenceOfCtlCommand)        {
            return (SequenceOfCtlCommand) {
        o
    }
    if (o != null)        {
            return new SequenceOfCtlCommand(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getCtlCommands(): CtlCommand {
    return ctlCommands
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(ctlCommands.toArray(new ASN1Encodable[0]))
    }

    public func addHashId8(items: CtlCommand...): Builder {
    this.items.appendAll([items])
    return this
    }

    public func build(): SequenceOfCtlCommand {
    return SequenceOfCtlCommand(items)
    }

}
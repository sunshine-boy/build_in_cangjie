// SequenceOfPsidGroupPermissions.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.SequenceOfPsidGroupPermissions
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class SequenceOfPsidGroupPermissions {

    static public func getInstance(obj: Any): SequenceOfPsidGroupPermissions {
    if (obj instanceof SequenceOfPsidGroupPermissions)        {
            return (SequenceOfPsidGroupPermissions) {
        obj
    }
    if (obj != null)        {
            return new SequenceOfPsidGroupPermissions(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getPsidGroupPermissions(): PsidGroupPermissions {
    return psidGroupPermissions
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(psidGroupPermissions.toArray(new PsidGroupPermissions[0]))
    }

    public func setGroupPermissions(groupPermissions: PsidGroupPermissions): Builder {
    this.groupPermissions.appendAll(groupPermissions)
    return this
    }

    public func addGroupPermission(permissions: PsidGroupPermissions...): Builder {
    this.groupPermissions.appendAll([permissions])
    return this
    }

    public func createSequenceOfPsidGroupPermissions(): SequenceOfPsidGroupPermissions {
    return SequenceOfPsidGroupPermissions(groupPermissions)
    }

}
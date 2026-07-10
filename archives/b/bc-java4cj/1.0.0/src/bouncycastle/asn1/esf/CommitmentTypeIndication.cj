// CommitmentTypeIndication.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.CommitmentTypeIndication
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class CommitmentTypeIndication {

    static public func getInstance(obj: Any): CommitmentTypeIndication {
    if (obj == null || obj instanceof CommitmentTypeIndication)        {
            return (CommitmentTypeIndication) {
        obj
    }
    return new CommitmentTypeIndication(ASN1Sequence.getInstance(obj))
    }

    public func getCommitmentTypeId(): ASN1ObjectIdentifier {
    return commitmentTypeId
    }

    public func getCommitmentTypeQualifier(): ASN1Sequence {
    return commitmentTypeQualifier
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(commitmentTypeId)
    if (commitmentTypeQualifier != null)        {
            v.add(commitmentTypeQualifier) {
    }
    return DERSequence(v)
    }

}
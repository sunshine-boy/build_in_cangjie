// CommitmentTypeQualifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.CommitmentTypeQualifier
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class CommitmentTypeQualifier {

    static public func getInstance(as: Any): CommitmentTypeQualifier {
    if (as instanceof CommitmentTypeQualifier)        {
            return (CommitmentTypeQualifier) {
        as
    }
    else if (as != null)        {
            return new CommitmentTypeQualifier(ASN1Sequence.getInstance(as));
        }
    return null
    }

    public func getCommitmentTypeIdentifier(): ASN1ObjectIdentifier {
    return commitmentTypeIdentifier
    }

    public func getQualifier(): ASN1Encodable {
    return qualifier
    }

    public func toASN1Primitive(): ASN1Primitive {
    let dev: ASN1EncodableVector = ASN1EncodableVector(2)
    dev.append(commitmentTypeIdentifier)
    if (qualifier != null)      {
          dev.add(qualifier) {
    }
    return DERSequence(dev)
    }

}
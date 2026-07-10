// DVCSErrorNotice.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.DVCSErrorNotice
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cmp::PKIStatusInfo
use bouncycastle::asn1::x509::GeneralName

class DVCSErrorNotice {

    static public func getInstance(obj: Any): DVCSErrorNotice {
    if (obj instanceof DVCSErrorNotice)        {
            return (DVCSErrorNotice) {
        obj
    }
    else if (obj != null)        {
            return new DVCSErrorNotice(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(transactionStatus)
    if (transactionIdentifier != null)        {
            v.add(transactionIdentifier) {
    }
    return DERSequence(v)
    }

    public func toString(): String {
    return (if("DVCSErrorNotice {\n" +            "transactionStatus: " + transactionStatus + "\n" +            (transactionIdentifier != null) { "transactionIdentifier } else { " + transactionIdentifier + "\n" : "") +            "}\n" })
    }

    public func getTransactionStatus(): PKIStatusInfo {
    return transactionStatus
    }

    public func getTransactionIdentifier(): GeneralName {
    return transactionIdentifier
    }

}
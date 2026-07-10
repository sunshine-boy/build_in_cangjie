// DVCSRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.DVCSRequest
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::GeneralName

class DVCSRequest {

    static public func getInstance(obj: Any): DVCSRequest {
    if (obj instanceof DVCSRequest)        {
            return (DVCSRequest) {
        obj
    }
    else if (obj != null)        {
            return new DVCSRequest(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(requestInformation)
    v.append(data)
    if (transactionIdentifier != null)        {
            v.add(transactionIdentifier) {
    }
    return DERSequence(v)
    }

    public func toString(): String {
    return (if("DVCSRequest {\n" +            "requestInformation: " + requestInformation + "\n" +            "data: " + data + "\n" +            (transactionIdentifier != null) { "transactionIdentifier } else { " + transactionIdentifier + "\n" : "") +            "}\n" })
    }

    public func getData(): Data {
    return data
    }

    public func getRequestInformation(): DVCSRequestInformation {
    return requestInformation
    }

    public func getTransactionIdentifier(): GeneralName {
    return transactionIdentifier
    }

}
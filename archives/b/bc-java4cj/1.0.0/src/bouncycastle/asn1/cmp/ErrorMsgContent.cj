// ErrorMsgContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.ErrorMsgContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class ErrorMsgContent {

    static public func getInstance(o: Any): ErrorMsgContent {
    if (o instanceof ErrorMsgContent)        {
            return (ErrorMsgContent) {
        o
    }
    if (o != null)        {
            return new ErrorMsgContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPKIStatusInfo(): PKIStatusInfo {
    return pkiStatusInfo
    }

    public func getErrorCode(): ASN1Integer {
    return errorCode
    }

    public func getErrorDetails(): PKIFreeText {
    return errorDetails
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(pkiStatusInfo)
    addOptional(v, errorCode)
    addOptional(v, errorDetails)
    return DERSequence(v)
    }

    public func addOptional(v: ASN1EncodableVector, obj: ASN1Encodable) {
    if (obj != null)        {
            v.add(obj) {
    }
    }

}
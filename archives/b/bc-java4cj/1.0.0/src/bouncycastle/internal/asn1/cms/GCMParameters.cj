// GCMParameters.cj — 自动翻译
// 源: org.bouncycastle.internal.asn1.cms.GCMParameters
// 模块: bouncycastle::internal::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays
use bouncycastle::util::Properties

class GCMParameters {

    static public func getInstance(obj: Any): GCMParameters {
    if (obj instanceof GCMParameters)        {
            return (GCMParameters) {
        obj
    }
    else if (obj != null)        {
            return new GCMParameters(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getNonce(): Array<Int8> {
    return Arrays.clone(nonce)
    }

    public func getIcvLen(): Int64 {
    return icvLen
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(new DEROctetString(nonce))
    if (icvLen != DEFAULT_ICVLEN)        {
            v.add(icvLen) {
    }
    return DERSequence(v)
    }

    static public func validateICVLen(icvLen: Int64): Int64 {
    let minLen: Int64 = (if(Properties.isOverrideSet(Properties.GCM_ALLOW_SHORT_TAGS)) { 4 } else { 12 })
    if (icvLen < minLen || icvLen > 16)        {
            throw new IllegalArgumentException("Invalid ICV length: " + icvLen) {
    }
    return icvLen
    }

}
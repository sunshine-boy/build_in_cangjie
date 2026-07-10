// KMACwithSHAKE256_params.cj — 自动翻译
// 源: org.bouncycastle.asn1.nist.KMACwithSHAKE256_params
// 模块: bouncycastle::asn1::nist

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class KMACwithSHAKE256_params {

    static public func getInstance(o: Any): KMACwithSHAKE256_params {
    if (o instanceof KMACwithSHAKE256_params)        {
            return (KMACwithSHAKE256_params) {
        o
    }
    else if (o != null)        {
            return new KMACwithSHAKE256_params(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getOutputLength(): Int64 {
    return outputLength
    }

    public func getCustomizationString(): Array<Int8> {
    return Arrays.clone(customizationString)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    if (outputLength != DEF_LENGTH)        {
            v.add(outputLength) {
    }
    if (customizationString.size != 0)        {
            v.append(new DEROctetString(getCustomizationString())) {
    }
    return DERSequence(v)
    }

}
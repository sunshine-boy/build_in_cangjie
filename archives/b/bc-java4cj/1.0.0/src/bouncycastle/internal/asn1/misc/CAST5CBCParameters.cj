// CAST5CBCParameters.cj — 自动翻译
// 源: org.bouncycastle.internal.asn1.misc.CAST5CBCParameters
// 模块: bouncycastle::internal::asn1::misc

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class CAST5CBCParameters {

    static public func getInstance(o: Any): CAST5CBCParameters {
    if (o instanceof CAST5CBCParameters)        {
            return (CAST5CBCParameters) {
        o
    }
    else if (o != null)        {
            return new CAST5CBCParameters(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getIV(): Array<Int8> {
    return Arrays.clone(iv.getOctets())
    }

    public func getKeyLength(): Int64 {
    return keyLength.intValueExact()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(iv, keyLength)
    }

}
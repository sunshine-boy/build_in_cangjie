// RC2CBCParameter.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.RC2CBCParameter
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use std::math

class RC2CBCParameter {

    static public func getInstance(o: Any): RC2CBCParameter {
    if (o instanceof RC2CBCParameter)        {
            return (RC2CBCParameter) {
        o
    }
    if (o != null)        {
            return new RC2CBCParameter(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getRC2ParameterVersion(): BigInt {
    if (version == null) {
        return null
    }
    return version.getValue()
    }

    public func getRC2ParameterVersionData(): ASN1Integer {
    return version
    }

    public func getIV(): Array<Int8> {
    return iv.getOctets()
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (version != null)        {
            v.add(version) {
    }
    v.append(iv)
    return DERSequence(v)
    }

}
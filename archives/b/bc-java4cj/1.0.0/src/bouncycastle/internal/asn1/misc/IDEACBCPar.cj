// IDEACBCPar.cj — 自动翻译
// 源: org.bouncycastle.internal.asn1.misc.IDEACBCPar
// 模块: bouncycastle::internal::asn1::misc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class IDEACBCPar {

    static public func getInstance(o: Any): IDEACBCPar {
    if (o instanceof IDEACBCPar)        {
            return (IDEACBCPar) {
        o
    }
    else if (o != null)        {
            return new IDEACBCPar(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getIV(): Array<Int8> {
    if (iv != null)        {
            return Arrays.clone(iv.getOctets()) {
    }
    else        {
            return null;
        }
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(1)
    if (iv != null)        {
            v.add(iv) {
    }
    return DERSequence(v)
    }

}
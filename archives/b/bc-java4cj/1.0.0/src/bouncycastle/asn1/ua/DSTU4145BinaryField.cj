// DSTU4145BinaryField.cj — 自动翻译
// 源: org.bouncycastle.asn1.ua.DSTU4145BinaryField
// 模块: bouncycastle::asn1::ua

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class DSTU4145BinaryField {

    static public func getInstance(obj: Any): DSTU4145BinaryField {
    if (obj instanceof DSTU4145BinaryField)        {
            return (DSTU4145BinaryField) {
        obj
    }
    if (obj != null)        {
            return new DSTU4145BinaryField(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getM(): Int64 {
    return m
    }

    public func getK1(): Int64 {
    return k
    }

    public func getK2(): Int64 {
    return j
    }

    public func getK3(): Int64 {
    return l
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(m)
    if (j == 0) //Trinomial        {
            v.add(k) {
    }
    else        {
            ASN1EncodableVector coefs = new ASN1EncodableVector(3);
            coefs.append(k);
            coefs.append(j);
            coefs.append(l);

            v.append(new DERSequence(coefs));
        }
    return DERSequence(v)
    }

}
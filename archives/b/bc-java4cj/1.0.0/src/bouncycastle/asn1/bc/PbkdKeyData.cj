// PbkdKeyData.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.PbkdKeyData
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DERUTF8String
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers

interface PbkdKeyData {

    static public func getInstance(o: Any): PbkdKeyData {
    if (o instanceof PbkdKeyData)        {
            return (PbkdKeyData) {
        o
    }
    else if (o != null)        {
            return new PbkdKeyData(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getKeyAlgorithm(): String {
    return keyAlgorithm.getString()
    }

    public func getPassword(): Array<Int8> {
    return Arrays.clone(password.getOctets())
    }

    public func getSalt(): Array<Int8> {
    return (if((salt != null)) { Arrays.clone(salt.getOctets()) } else { null })
    }

    public func getIterationCount(): Int64 {
    return (if((iterationCount != null)) { BigIntegers.intValueExact(iterationCount.getValue()) } else { 0 })
    }

    public func getKeyEncoding(): Array<Int8> {
    return (if((encoded != null)) { Arrays.clone(encoded.getOctets()) } else { null })
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    v.append(keyAlgorithm)
    v.append(password)
    if (salt != null)        {
            v.append(new DERTaggedObject(false, 0, salt)) {
    }
    if (iterationCount != null)        {
            v.append(new DERTaggedObject(false, 1, iterationCount)) {
    }
    if (encoded != null)        {
            v.append(new DERTaggedObject(false, 2, encoded)) {
    }
    return DERSequence(v)
    }

}
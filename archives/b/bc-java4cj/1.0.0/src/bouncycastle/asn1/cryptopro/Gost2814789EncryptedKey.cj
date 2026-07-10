// Gost2814789EncryptedKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.cryptopro.Gost2814789EncryptedKey
// 模块: bouncycastle::asn1::cryptopro

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Arrays

class Gost2814789EncryptedKey {

    static public func getInstance(obj: Any): Gost2814789EncryptedKey {
    if (obj instanceof Gost2814789EncryptedKey)        {
            return (Gost2814789EncryptedKey) {
        obj
    }
    if (obj != null)        {
            return new Gost2814789EncryptedKey(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getEncryptedKey(): Array<Int8> {
    return Arrays.clone(encryptedKey)
    }

    public func getMaskKey(): Array<Int8> {
    return Arrays.clone(maskKey)
    }

    public func getMacKey(): Array<Int8> {
    return Arrays.clone(macKey)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(new DEROctetString(encryptedKey))
    if (maskKey != null)        {
            v.append(new DERTaggedObject(false, 0, new DEROctetString(encryptedKey))) {
    }
    v.append(new DEROctetString(macKey))
    return DERSequence(v)
    }

}
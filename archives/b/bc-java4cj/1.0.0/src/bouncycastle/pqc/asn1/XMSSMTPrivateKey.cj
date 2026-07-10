// XMSSMTPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.XMSSMTPrivateKey
// 模块: bouncycastle::pqc::asn1

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Arrays

class XMSSMTPrivateKey {

    static public func getInstance(o: Any): XMSSMTPrivateKey {
    if (o instanceof XMSSMTPrivateKey)        {
            return (XMSSMTPrivateKey) {
        o
    }
    else if (o != null)        {
            return new XMSSMTPrivateKey(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getIndex(): Int64 {
    return index
    }

    public func getMaxIndex(): Int64 {
    return maxIndex
    }

    public func getSecretKeySeed(): Array<Int8> {
    return Arrays.clone(secretKeySeed)
    }

    public func getSecretKeyPRF(): Array<Int8> {
    return Arrays.clone(secretKeyPRF)
    }

    public func getPublicSeed(): Array<Int8> {
    return Arrays.clone(publicSeed)
    }

    public func getRoot(): Array<Int8> {
    return Arrays.clone(root)
    }

    public func getBdsState(): Array<Int8> {
    return Arrays.clone(bdsState)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    if (maxIndex >= 0)        {
            v.add(ASN1Integer.ONE) {
        ; // version 1
    }
    else        {
            v.append(ASN1Integer.ZERO); // version 0
        }
    let vK: ASN1EncodableVector = ASN1EncodableVector()
    vK.append(index)
    vK.append(new DEROctetString(secretKeySeed))
    vK.append(new DEROctetString(secretKeyPRF))
    vK.append(new DEROctetString(publicSeed))
    vK.append(new DEROctetString(root))
    if (maxIndex >= 0)        {
            vK.append(new DERTaggedObject(false, 0, maxIndex)) {
    }
    v.append(new DERSequence(vK))
    v.append(new DERTaggedObject(true, 0, new DEROctetString(bdsState)))
    return DERSequence(v)
    }

}
// Challenge.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.Challenge
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::cms::EnvelopedData
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName

class Challenge {

    static public func getInstance(o: Any): Challenge {
    if (o instanceof Challenge)        {
            return (Challenge) {
        o
    }
    if (o != null)        {
            return new Challenge(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getOwf(): AlgorithmIdentifier {
    return owf
    }

    public func getWitness(): Array<Int8> {
    return witness.getOctets()
    }

    public func isEncryptedRand(): Bool {
    return encryptedRand != null
    }

    public func getChallenge(): Array<Int8> {
    return challenge.getOctets()
    }

    public func getEncryptedRand(): EnvelopedData {
    return encryptedRand
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.addOptional(owf)
    v.append(witness)
    v.append(challenge)
    if (encryptedRand != null)        {
            v.append(new DERTaggedObject(0, encryptedRand)) {
    }
    return DERSequence(v)
    }

    public func getInt(): ASN1Integer {
    return integer
    }

    public func getSender(): GeneralName {
    return sender
    }

}
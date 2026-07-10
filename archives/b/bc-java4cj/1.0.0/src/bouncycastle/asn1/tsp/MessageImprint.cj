// MessageImprint.cj — 自动翻译
// 源: org.bouncycastle.asn1.tsp.MessageImprint
// 模块: bouncycastle::asn1::tsp

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class MessageImprint {

    static public func getInstance(o: Any): MessageImprint {
    if (o instanceof MessageImprint)        {
            return (MessageImprint) {
        o
    }
    if (o != null)        {
            return new MessageImprint(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    return hashAlgorithm
    }

    public func getHashedMessage(): Array<Int8> {
    return Arrays.clone(hashedMessage)
    }

    public func getHashedMessageLength(): Int64 {
    return hashedMessage.size
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(hashAlgorithm, new DEROctetString(hashedMessage))
    }

}
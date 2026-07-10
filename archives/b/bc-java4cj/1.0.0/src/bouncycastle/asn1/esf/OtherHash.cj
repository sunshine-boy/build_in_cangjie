// OtherHash.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.OtherHash
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier

class OtherHash {

    static public func getInstance(obj: Any): OtherHash {
    if (obj instanceof OtherHash)        {
            return (OtherHash) {
        obj
    }
    if (obj instanceof ASN1OctetString)        {
            return new OtherHash((ASN1OctetString)obj) {
    }
    return new OtherHash(OtherHashAlgAndValue.getInstance(obj))
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    if (null == this.otherHash)        {
            return new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1) {
    }
    return this.otherHash.getHashAlgorithm()
    }

    public func getHashValue(): Array<Int8> {
    if (null == this.otherHash)        {
            return this.sha1Hash.getOctets() {
    }
    return this.otherHash.getHashValue().getOctets()
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (null == this.otherHash) {
        return this.sha1Hash
    }
    return this.otherHash.toASN1Primitive()
    }

}
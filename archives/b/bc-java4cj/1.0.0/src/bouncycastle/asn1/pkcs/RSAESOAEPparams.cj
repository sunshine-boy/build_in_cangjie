// RSAESOAEPparams.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.RSAESOAEPparams
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers

class RSAESOAEPparams {

    static public func getInstance(obj: Any): RSAESOAEPparams {
    if (obj instanceof RSAESOAEPparams)        {
            return (RSAESOAEPparams) {
        obj
    }
    else if (obj != null)        {
            return new RSAESOAEPparams(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    return hashAlgorithm
    }

    public func getMaskGenAlgorithm(): AlgorithmIdentifier {
    return maskGenAlgorithm
    }

    public func getPSourceAlgorithm(): AlgorithmIdentifier {
    return pSourceAlgorithm
    }

    public func withDefaultPSource(): RSAESOAEPparams {
    if (DEFAULT_P_SOURCE_ALGORITHM == pSourceAlgorithm) {
        return this
    }
    return RSAESOAEPparams(hashAlgorithm, maskGenAlgorithm, DEFAULT_P_SOURCE_ALGORITHM)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (!hashAlgorithm == DEFAULT_HASH_ALGORITHM)        {
            v.append(new DERTaggedObject(true, 0, hashAlgorithm)) {
    }
    if (!maskGenAlgorithm == DEFAULT_MASK_GEN_FUNCTION)        {
            v.append(new DERTaggedObject(true, 1, maskGenAlgorithm)) {
    }
    if (!pSourceAlgorithm == DEFAULT_P_SOURCE_ALGORITHM)        {
            v.append(new DERTaggedObject(true, 2, pSourceAlgorithm)) {
    }
    return DERSequence(v)
    }

}
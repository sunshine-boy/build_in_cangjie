// RSASSAPSSparams.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.RSASSAPSSparams
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use std::math

class RSASSAPSSparams {

    static public func getInstance(obj: Any): RSASSAPSSparams {
    if (obj instanceof RSASSAPSSparams)        {
            return (RSASSAPSSparams) {
        obj
    }
    else if (obj != null)        {
            return new RSASSAPSSparams(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    return hashAlgorithm
    }

    public func getMaskGenAlgorithm(): AlgorithmIdentifier {
    return maskGenAlgorithm
    }

    public func getSaltLength(): BigInt {
    return saltLength.getValue()
    }

    public func getTrailerField(): BigInt {
    return trailerField.getValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    if (!hashAlgorithm == DEFAULT_HASH_ALGORITHM)        {
            v.append(new DERTaggedObject(true, 0, hashAlgorithm)) {
    }
    if (!maskGenAlgorithm == DEFAULT_MASK_GEN_FUNCTION)        {
            v.append(new DERTaggedObject(true, 1, maskGenAlgorithm)) {
    }
    if (!saltLength == DEFAULT_SALT_LENGTH)        {
            v.append(new DERTaggedObject(true, 2, saltLength)) {
    }
    if (!trailerField == DEFAULT_TRAILER_FIELD)        {
            v.append(new DERTaggedObject(true, 3, trailerField)) {
    }
    return DERSequence(v)
    }

}
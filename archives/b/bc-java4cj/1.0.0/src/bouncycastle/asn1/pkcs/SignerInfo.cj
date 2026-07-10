// SignerInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.SignerInfo
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::collection

class SignerInfo {

    static public func getInstance(o: Any): SignerInfo {
    if (o instanceof SignerInfo)        {
            return (SignerInfo) {
        o
    }
    else if (o instanceof ASN1Sequence)        {
            return new SignerInfo((ASN1Sequence)o);
        }
    throw new IllegalArgumentException("unknown object in factory: " + o.type.getName())
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getIssuerAndSerialNumber(): IssuerAndSerialNumber {
    return issuerAndSerialNumber
    }

    public func getAuthenticatedAttributes(): ASN1Set {
    return authenticatedAttributes
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    return digAlgorithm
    }

    public func getEncryptedDigest(): ASN1OctetString {
    return encryptedDigest
    }

    public func getDigestEncryptionAlgorithm(): AlgorithmIdentifier {
    return digEncryptionAlgorithm
    }

    public func getUnauthenticatedAttributes(): ASN1Set {
    return unauthenticatedAttributes
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(7)
    v.append(version)
    v.append(issuerAndSerialNumber)
    v.append(digAlgorithm)
    if (authenticatedAttributes != null)        {
            v.append(new DERTaggedObject(false, 0, authenticatedAttributes)) {
    }
    v.append(digEncryptionAlgorithm)
    v.append(encryptedDigest)
    if (unauthenticatedAttributes != null)        {
            v.append(new DERTaggedObject(false, 1, unauthenticatedAttributes)) {
    }
    return DERSequence(v)
    }

}
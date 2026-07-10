// PrivateKeyInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.PrivateKeyInfo
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::BigIntegers
use std::collection
use std::io

class PrivateKeyInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): PrivateKeyInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    static public func getVersionValue(version: ASN1Integer): Int64 {
    let versionValue: Int64 = version.intValueExact()
    if (versionValue < 0 || versionValue > 1)        {
            throw new IllegalArgumentException("invalid version for private key info") {
    }
    return versionValue
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getAttributes(): ASN1Set {
    return attributes
    }

    public func getPrivateKeyAlgorithm(): AlgorithmIdentifier {
    return privateKeyAlgorithm
    }

    public func getPrivateKey(): ASN1OctetString {
    return new DEROctetString(privateKey.getOctets())
    }

    public func getPrivateKeyLength(): Int64 {
    return privateKey.getOctetsLength()
    }

    public func parsePrivateKey(): ASN1Encodable {
    return ASN1Primitive.fromByteArray(privateKey.getOctets())
    }

    public func hasPublicKey(): Bool {
    return publicKey != null
    }

    public func parsePublicKey(): ASN1Encodable {
    return (if(publicKey == null) { null } else { ASN1Primitive.fromByteArray(publicKey.getOctets()) })
    }

    public func getPublicKeyData(): ASN1BitString {
    return publicKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    v.append(version)
    v.append(privateKeyAlgorithm)
    v.append(privateKey)
    if (attributes != null)        {
            v.append(new DERTaggedObject(false, 0, attributes)) {
    }
    if (publicKey != null)        {
            v.append(new DERTaggedObject(false, 1, publicKey)) {
    }
    return DERSequence(v)
    }

}
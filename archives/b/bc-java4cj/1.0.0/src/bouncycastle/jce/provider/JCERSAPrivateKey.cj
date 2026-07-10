// JCERSAPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JCERSAPrivateKey
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::util::BigIntegers
use std::collection
use std::io
use std::math
use std::security

interface JCERSAPrivateKey {

    public func getModulus(): BigInt {
    return modulus
    }

    public func getPrivateExponent(): BigInt {
    return privateExponent
    }

    public func getAlgorithm(): String {
    return "RSA"
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    return KeyUtil.getEncodedPrivateKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), new org.bouncycastle.asn1.pkcs.RSAPrivateKey(getModulus(), ZERO, getPrivateExponent(), ZERO, ZERO, ZERO, ZERO, ZERO))
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof RSAPrivateKey)) {
        return false
    }
    if (o == this) {
        return true
    }
    let key: RSAPrivateKey = (o as RSAPrivateKey)
    let len: Int64 = max(            (getModulus().bitLength() + 7) / 8,            (key.getModulus().bitLength() + 7) / 8)
    return getModulus().equals(key.getModulus())            && BigIntegers.areSecretValuesEqual(len, getPrivateExponent(), key.getPrivateExponent())
    }

    public func hashCode(): Int64 {
    return getModulus().hashCode()
    }

    public func setBagAttribute(oid: ASN1ObjectIdentifier, attribute: ASN1Encodable) {
    attrCarrier.setBagAttribute(oid, attribute)
    }

    public func getBagAttribute(oid: ASN1ObjectIdentifier): ASN1Encodable {
    return attrCarrier.getBagAttribute(oid)
    }

    public func getBagAttributeKeys(): Enumeration {
    return attrCarrier.getBagAttributeKeys()
    }

    public func hasFriendlyName(): Bool {
    return attrCarrier.hasFriendlyName()
    }

    public func setFriendlyName(friendlyName: String) {
    attrCarrier.setFriendlyName(friendlyName)
    }

    public func readObject(in: ObjectInputStream) {
    this.modulus = (BigInteger)in.readObject()
    this.attrCarrier = new PKCS12BagAttributeCarrierImpl()
    attrCarrier.readObject(in)
    this.privateExponent = (BigInteger)in.readObject()
    }

    public func writeObject(out: ObjectOutputStream) {
    out.writeObject(modulus)
    attrCarrier.writeObject(out)
    out.writeObject(privateExponent)
    }

}
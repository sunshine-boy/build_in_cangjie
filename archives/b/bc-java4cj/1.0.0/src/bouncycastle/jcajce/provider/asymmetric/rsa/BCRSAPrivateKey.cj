// BCRSAPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.BCRSAPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::jcajce::interfaces::BCKey
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::collection
use std::io
use std::math
use std::security

interface BCRSAPrivateKey {

    public func getModulus(): BigInt {
    return modulus
    }

    public func getPrivateExponent(): BigInt {
    return privateExponent
    }

    public func getAlgorithm(): String {
    if (algorithmIdentifier.getAlgorithm().equals(PKCSObjectIdentifiers.id_RSASSA_PSS)) {
        return "RSASSA-PSS"
    }
    return "RSA"
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    return KeyUtil.getEncodedPrivateKeyInfo(algorithmIdentifier, new org.bouncycastle.asn1.pkcs.RSAPrivateKey(getModulus(), ZERO, getPrivateExponent(), ZERO, ZERO, ZERO, ZERO, ZERO))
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
    in.defaultReadObject()
    if (algorithmIdentifierEnc == null)        {
            algorithmIdentifierEnc = getEncoding(BCRSAPublicKey.DEFAULT_ALGORITHM_IDENTIFIER) {
    }
    this.algorithmIdentifier = AlgorithmIdentifier.getInstance(algorithmIdentifierEnc)
    this.attrCarrier = new PKCS12BagAttributeCarrierImpl()
    this.rsaPrivateKey = new RSAKeyParameters(true, modulus, privateExponent)
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    buf.append("RSA Private Key [").append(                    RSAUtil.generateKeyFingerprint(this.getModulus())).append("],[]").append(nl)
    buf.append("            modulus: ").append(this.getModulus().toString(16)).append(nl)
    return buf.toString()
    }

    static public func getEncoding(algorithmIdentifier: AlgorithmIdentifier): Array<Int8> {
    try        {
            return algorithmIdentifier.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

}
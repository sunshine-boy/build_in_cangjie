// BCDSAPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dsa.BCDSAPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::dsa

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DSAParameter
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jcajce::provider::asymmetric::util::PrivateKeyHashUtil
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::collection
use std::io
use std::math
use std::security

interface BCDSAPrivateKey {

    public func getAlgorithm(): String {
    return "DSA"
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    return KeyUtil.getEncodedPrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, new DSAParameter(dsaSpec.getP(), dsaSpec.getQ(), dsaSpec.getG()).toASN1Primitive()), new ASN1Integer(getX()))
    }

    public func getParams(): DSAParams {
    return dsaSpec
    }

    public func getX(): BigInt {
    return x
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof DSAPrivateKey)) {
        return false
    }
    let other: DSAPrivateKey = (o as DSAPrivateKey)
    let len: Int64 = max(            (getParams().getQ().bitLength() + 7) / 8,            (other.getParams().getQ().bitLength() + 7) / 8)
    return this.getParams().getG().equals(other.getParams().getG())            && this.getParams().getP().equals(other.getParams().getP())            && this.getParams().getQ().equals(other.getParams().getQ())            && BigIntegers.areSecretValuesEqual(len, this.getX(), other.getX())
    }

    public func hashCode(): Int64 {
    return PrivateKeyHashUtil.dsaHashCode(getParams(), getX())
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
    this.dsaSpec = new DSAParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject(), (BigInteger)in.readObject())
    this.attrCarrier = new PKCS12BagAttributeCarrierImpl()
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(dsaSpec.getP())
    out.writeObject(dsaSpec.getQ())
    out.writeObject(dsaSpec.getG())
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    let y: BigInt = getParams().getG().modPow(x, getParams().getP())
    buf.append("DSA Private Key [").append(DSAUtil.generateKeyFingerprint(y, getParams())).append("]").append(nl)
    buf.append("            Y: ").append(y.toString(16)).append(nl)
    return buf.toString()
    }

}
// JDKDSAPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JDKDSAPrivateKey
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DSAParameter
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jcajce::provider::asymmetric::util::PrivateKeyHashUtil
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::util::BigIntegers
use std::collection
use std::io
use std::math
use std::security

interface JDKDSAPrivateKey {

    public func getAlgorithm(): String {
    return "DSA"
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            PrivateKeyInfo          info = new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, new DSAParameter(dsaSpec.getP(), dsaSpec.getQ(), dsaSpec.getG())), new ASN1Integer(getX()));

            return info.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            return null;
        }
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
    this.x = (BigInteger)in.readObject()
    this.dsaSpec = new DSAParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject(), (BigInteger)in.readObject())
    this.attrCarrier = new PKCS12BagAttributeCarrierImpl()
    attrCarrier.readObject(in)
    }

    public func writeObject(out: ObjectOutputStream) {
    out.writeObject(x)
    out.writeObject(dsaSpec.getP())
    out.writeObject(dsaSpec.getQ())
    out.writeObject(dsaSpec.getG())
    attrCarrier.writeObject(out)
    }

}
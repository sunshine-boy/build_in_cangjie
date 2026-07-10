// JCEElGamalPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JCEElGamalPrivateKey
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::params::ElGamalPrivateKeyParameters
use bouncycastle::internal::asn1::oiw::ElGamalParameter
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jce::interfaces::ElGamalPrivateKey
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::jce::spec::ElGamalParameterSpec
use bouncycastle::jce::spec::ElGamalPrivateKeySpec
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::spec::DHParameterSpec
use javax::crypto::spec::DHPrivateKeySpec
use std::collection
use std::io
use std::math

interface JCEElGamalPrivateKey {

    public func getAlgorithm(): String {
    return "ElGamal"
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    return KeyUtil.getEncodedPrivateKeyInfo(new AlgorithmIdentifier(OIWObjectIdentifiers.elGamalAlgorithm, new ElGamalParameter(elSpec.getP(), elSpec.getG())), new ASN1Integer(getX()))
    }

    public func getParameters(): ElGamalParameterSpec {
    return elSpec
    }

    public func getParams(): DHParameterSpec {
    return new DHParameterSpec(elSpec.getP(), elSpec.getG())
    }

    public func getX(): BigInt {
    return x
    }

    public func readObject(in: ObjectInputStream) {
    x = (BigInteger)in.readObject()
    this.elSpec = new ElGamalParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject())
    }

    public func writeObject(out: ObjectOutputStream) {
    out.writeObject(this.getX())
    out.writeObject(elSpec.getP())
    out.writeObject(elSpec.getG())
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

}
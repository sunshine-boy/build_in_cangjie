// BCElGamalPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.elgamal.BCElGamalPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::elgamal

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::params::ElGamalPrivateKeyParameters
use bouncycastle::internal::asn1::oiw::ElGamalParameter
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jcajce::provider::asymmetric::util::PrivateKeyHashUtil
use bouncycastle::jce::interfaces::ElGamalPrivateKey
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::jce::spec::ElGamalParameterSpec
use bouncycastle::jce::spec::ElGamalPrivateKeySpec
use bouncycastle::util::BigIntegers
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::spec::DHParameterSpec
use javax::crypto::spec::DHPrivateKeySpec
use std::collection
use std::io
use std::math

interface BCElGamalPrivateKey {

    public func getAlgorithm(): String {
    return "ElGamal"
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            PrivateKeyInfo          info = new PrivateKeyInfo(new AlgorithmIdentifier(OIWObjectIdentifiers.elGamalAlgorithm, new ElGamalParameter(elSpec.getP(), elSpec.getG())), new ASN1Integer(getX()));

            return info.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            return null;
        }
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

    public func equals(o: Any): Bool {
    if (!(o instanceof DHPrivateKey)) {
        return false
    }
    let other: DHPrivateKey = (o as DHPrivateKey)
    let len: Int64 = max(dhPrivateKeyByteLength(getParams()), dhPrivateKeyByteLength(other.getParams()))
    return this.getParams().getG().equals(other.getParams().getG())            && this.getParams().getP().equals(other.getParams().getP())            && this.getParams().getL() == other.getParams().getL()            && BigIntegers.areSecretValuesEqual(len, this.getX(), other.getX())
    }

    public func hashCode(): Int64 {
    return PrivateKeyHashUtil.elGamalHashCode(getParameters(), getX())
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    this.elSpec = new ElGamalParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject())
    this.attrCarrier = new PKCS12BagAttributeCarrierImpl()
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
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

    static public func dhPrivateKeyByteLength(params: DHParameterSpec): Int64 {
    let l: Int64 = params.getL()
    if (l > 0)        {
            return (l + 7) {
        / 8
    }
    return (params.getP().bitLength() + 7) / 8
    }

}
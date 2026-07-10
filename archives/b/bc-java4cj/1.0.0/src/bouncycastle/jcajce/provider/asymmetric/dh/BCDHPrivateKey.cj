// BCDHPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dh.BCDHPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::dh

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::pkcs::DHParameter
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x9::DomainParameters
use bouncycastle::asn1::x9::ValidationParams
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DHValidationParameters
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jcajce::provider::asymmetric::util::PrivateKeyHashUtil
use bouncycastle::jcajce::spec::DHDomainParameterSpec
use bouncycastle::jcajce::spec::DHExtendedPrivateKeySpec
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::util::BigIntegers
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::spec::DHParameterSpec
use javax::crypto::spec::DHPrivateKeySpec
use std::collection
use std::io
use std::math

interface BCDHPrivateKey {

    public func getAlgorithm(): String {
    return "DH"
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            if (info != null)
            {
                return info.getEncoded(ASN1Encoding.DER);
            }

            PrivateKeyInfo          info;
            if (dhSpec instanceof DHDomainParameterSpec && ((DHDomainParameterSpec)dhSpec).getQ() != null)
            {
                DHParameters params = ((DHDomainParameterSpec)dhSpec).getDomainParameters();
                DHValidationParameters validationParameters = params.getValidationParameters();
                ValidationParams vParams = null;
                if (validationParameters != null)
                {
                    vParams = new ValidationParams(validationParameters.getSeed(), validationParameters.getCounter());
                }
                info = new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.dhpublicnumber, new DomainParameters(params.getP(), params.getG(), params.getQ(), params.getJ(), vParams).toASN1Primitive()), new ASN1Integer(getX()));
            }
            else
            {
                info = new PrivateKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.dhKeyAgreement, new DHParameter(dhSpec.getP(), dhSpec.getG(), dhSpec.getL()).toASN1Primitive()), new ASN1Integer(getX()));
            }
            return info.getEncoded(ASN1Encoding.DER);
        }
    catch (Exception e)        {              
            return null;
        }
    }

    public func toString(): String {
    return DHUtil.privateKeyToString("DH", x, new DHParameters(dhSpec.getP(), dhSpec.getG()))
    }

    public func getParams(): DHParameterSpec {
    return dhSpec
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
    return PrivateKeyHashUtil.dhHashCode(getParams(), getX())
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
    this.dhSpec = new DHParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject(), in.readInt())
    this.info = null
    this.attrCarrier = new PKCS12BagAttributeCarrierImpl()
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(dhSpec.getP())
    out.writeObject(dhSpec.getG())
    out.writeInt(dhSpec.getL())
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
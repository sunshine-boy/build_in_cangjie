// JCEDHPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JCEDHPrivateKey
// 模块: bouncycastle::jce::provider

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
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::spec::DHParameterSpec
use javax::crypto::spec::DHPrivateKeySpec
use std::collection
use std::io
use std::math

interface JCEDHPrivateKey {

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

            PrivateKeyInfo          info = new PrivateKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.dhKeyAgreement, new DHParameter(dhSpec.getP(), dhSpec.getG(), dhSpec.getL())), new ASN1Integer(getX()));

            return info.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getParams(): DHParameterSpec {
    return dhSpec
    }

    public func getX(): BigInt {
    return x
    }

    public func readObject(in: ObjectInputStream) {
    x = (BigInteger)in.readObject()
    this.dhSpec = new DHParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject(), in.readInt())
    }

    public func writeObject(out: ObjectOutputStream) {
    out.writeObject(this.getX())
    out.writeObject(dhSpec.getP())
    out.writeObject(dhSpec.getG())
    out.writeInt(dhSpec.getL())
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
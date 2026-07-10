// PublicKeyFactory.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.PublicKeyFactory
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::DHParameter
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSAPublicKey
use bouncycastle::asn1::ua::DSTU4145BinaryField
use bouncycastle::asn1::ua::DSTU4145ECBinary
use bouncycastle::asn1::ua::DSTU4145NamedCurves
use bouncycastle::asn1::ua::DSTU4145Params
use bouncycastle::asn1::ua::DSTU4145PointEncoder
use bouncycastle::asn1::ua::UAObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DSAParameter
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::asn1::x9::DHPublicKey
use bouncycastle::asn1::x9::DomainParameters
use bouncycastle::asn1::x9::ValidationParams
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::asn1::x9::X9IntegerConverter
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::CMCEParameters
use bouncycastle::crypto::params::CMCEPublicKeyParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::crypto::params::DHValidationParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECGOST3410Parameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::crypto::params::ElGamalParameters
use bouncycastle::crypto::params::ElGamalPublicKeyParameters
use bouncycastle::crypto::params::FrodoKEMParameters
use bouncycastle::crypto::params::FrodoKEMPublicKeyParameters
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::SLHDSAParameters
use bouncycastle::crypto::params::SLHDSAPublicKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::internal::asn1::iso::ISOIECObjectIdentifiers
use bouncycastle::internal::asn1::oiw::ElGamalParameter
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::math

class PublicKeyFactory {

    static public func createKey(keyInfoData: Array<Int8>): AsymmetricKeyParameter {
    if (keyInfoData == null)        {
            throw new IllegalArgumentException("keyInfoData array null") {
    }
    if (keyInfoData.size == 0)        {
            throw new IllegalArgumentException("keyInfoData array empty") {
    }
    return createKey(SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(keyInfoData)))
    }

    public func reverseBytes(bytes: Array<Int8>) {
    var tmp: Int8
    for (i in 0..bytes.size / 2) {
        tmp = bytes[i]
        bytes[i] = bytes[bytes.size - 1 - i]
        bytes[bytes.size - 1 - i] = tmp
    }
    }

    static public func getRawKey(keyInfo: SubjectPublicKeyInfo, defaultParams: Any): Array<Int8> {
    // * TODO[RFC 8422]
         * - Require defaultParams == null?
         * - Require keyInfo.getAlgorithm().getParameters() == null?
    // return keyInfo.getPublicKeyData().getOctets();
    }

}
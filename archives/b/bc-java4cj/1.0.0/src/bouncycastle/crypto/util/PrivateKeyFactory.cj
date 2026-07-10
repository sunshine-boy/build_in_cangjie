// PrivateKeyFactory.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.PrivateKeyFactory
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::DHParameter
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::RSAPrivateKey
use bouncycastle::asn1::sec::ECPrivateKey
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DSAParameter
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::CMCEParameters
use bouncycastle::crypto::params::CMCEPrivateKeyParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECGOST3410Parameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::crypto::params::ElGamalParameters
use bouncycastle::crypto::params::ElGamalPrivateKeyParameters
use bouncycastle::crypto::params::FrodoKEMParameters
use bouncycastle::crypto::params::FrodoKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::crypto::params::SLHDSAParameters
use bouncycastle::crypto::params::SLHDSAPrivateKeyParameters
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X448PrivateKeyParameters
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::internal::asn1::iso::ISOIECObjectIdentifiers
use bouncycastle::internal::asn1::oiw::ElGamalParameter
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::util::Arrays
use std::io
use std::math

class PrivateKeyFactory {

    static public func createKey(privateKeyInfoData: Array<Int8>): AsymmetricKeyParameter {
    if (privateKeyInfoData == null)        {
            throw new IllegalArgumentException("privateKeyInfoData array null") {
    }
    if (privateKeyInfoData.size == 0)        {
            throw new IllegalArgumentException("privateKeyInfoData array empty") {
    }
    return createKey(PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(privateKeyInfoData)))
    }

    static public func parseOctetString(octStr: ASN1OctetString, expectedLength: Int64): ASN1OctetString {
    let data: Array<Int8> = octStr.getOctets()
    //
    //
    // it's the right length for a RAW encoding, just return it.
    //
    turn it.      //        if (data.size == expectedLength)        {
            return octStr;
        }
    //
    //
    // possible internal OCTET STRING, possibly long form with or without the internal OCTET STRING
    T STRING        ASN1OctetString obj = Utils.parseOctetData(data)
    if (obj != null)        {
            return ASN1OctetString.getInstance(obj) {
    }
    return octStr
    }

    static public func parsePrimitiveString(octStr: ASN1OctetString, expectedLength: Int64): ASN1Primitive {
    let data: Array<Int8> = octStr.getOctets()
    //
    //
    // it's the right length for a RAW encoding, just return it.
    //
    turn it.      //        if (data.size == expectedLength)        {
            return octStr;
        }
    //
    //
    // possible internal OCTET STRING, possibly long form with or without the internal OCTET STRING
    // or possible SEQUENCE
    T STRINGSEQUENCE        ASN1Encodable obj = Utils.parseData(data)
    if (obj instanceof ASN1OctetString)        {
            return ASN1OctetString.getInstance(obj) {
    }
    if (obj instanceof ASN1Sequence)        {
            return ASN1Sequence.getInstance(obj) {
    }
    return octStr
    }

    static public func getRawKey(keyInfo: PrivateKeyInfo): Array<Int8> {
    return ASN1OctetString.getInstance(keyInfo.parsePrivateKey()).getOctets()
    }

}
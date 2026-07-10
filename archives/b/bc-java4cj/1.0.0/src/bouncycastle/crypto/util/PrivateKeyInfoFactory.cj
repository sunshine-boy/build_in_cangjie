// PrivateKeyInfoFactory.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.PrivateKeyInfoFactory
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::RSAPrivateKey
use bouncycastle::asn1::sec::ECPrivateKey
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DSAParameter
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::CMCEPrivateKeyParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECGOST3410Parameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::crypto::params::FrodoKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::crypto::params::SLHDSAPrivateKeyParameters
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X448PrivateKeyParameters
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use std::collection
use std::io
use std::math

class PrivateKeyInfoFactory {

    static public func createPrivateKeyInfo(privateKey: AsymmetricKeyParameter): PrivateKeyInfo {
    return createPrivateKeyInfo(privateKey, null)
    }

    static public func getBasicPQCEncoding(seed: Array<Int8>, expanded: Array<Int8>): ASN1Sequence {
    return new DERSequence(new DEROctetString(seed), new DEROctetString(expanded))
    }

    static public func extractBytes(encKey: Array<Int8>, size: Int64, offSet: Int64, bI: BigInt) {
    let val: Array<Int8> = bI.toByteArray()
    if (val.size < size)        {
            byte[] tmp = new byte[size];
            System.arraycopy(val, 0, tmp, tmp.size - val.size, val.size) {
        ;
            val = tmp
    }
    var i = 0
    while (i != size) {
        encKey[offSet + i] = val[val.size - 1 - i]
        i++
    }
    }

}
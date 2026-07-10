// PublicKeyFactory.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.util.PublicKeyFactory
// 模块: bouncycastle::pqc::crypto::util

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::internal::asn1::isara::IsaraObjectIdentifiers
use bouncycastle::pqc::asn1::CMCEPublicKey
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::asn1::SPHINCS256KeyParams
use bouncycastle::pqc::crypto::cmce::CMCEParameters
use bouncycastle::pqc::crypto::cmce::CMCEPublicKeyParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumPublicKeyParameters
use bouncycastle::pqc::crypto::falcon::FalconParameters
use bouncycastle::pqc::crypto::falcon::FalconPublicKeyParameters
use bouncycastle::pqc::crypto::frodo::FrodoParameters
use bouncycastle::pqc::crypto::frodo::FrodoPublicKeyParameters
use bouncycastle::pqc::crypto::hqc::HQCParameters
use bouncycastle::pqc::crypto::hqc::HQCPublicKeyParameters
use bouncycastle::pqc::crypto::mldsa::MLDSAParameters
use bouncycastle::pqc::crypto::mldsa::MLDSAPublicKeyParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMPublicKeyParameters
use bouncycastle::pqc::crypto::newhope::NHPublicKeyParameters
use bouncycastle::pqc::crypto::ntru::NTRUParameters
use bouncycastle::pqc::crypto::ntru::NTRUPublicKeyParameters
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimeParameters
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimePublicKeyParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimePublicKeyParameters
use bouncycastle::pqc::crypto::saber::SABERParameters
use bouncycastle::pqc::crypto::saber::SABERPublicKeyParameters
use bouncycastle::pqc::crypto::slhdsa::SLHDSAParameters
use bouncycastle::pqc::crypto::slhdsa::SLHDSAPublicKeyParameters
use bouncycastle::pqc::crypto::sphincs::SPHINCSPublicKeyParameters
use bouncycastle::pqc::legacy::bike::BIKEParameters
use bouncycastle::pqc::legacy::bike::BIKEPublicKeyParameters
use bouncycastle::pqc::legacy::picnic::PicnicParameters
use bouncycastle::pqc::legacy::picnic::PicnicPublicKeyParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusPublicKeyParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::collection
use std::io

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

}
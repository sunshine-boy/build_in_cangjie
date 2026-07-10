// PrivateKeyInfoFactory.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory
// 模块: bouncycastle::pqc::crypto::util

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::asn1::CMCEPrivateKey
use bouncycastle::pqc::asn1::CMCEPublicKey
use bouncycastle::pqc::asn1::FalconPrivateKey
use bouncycastle::pqc::asn1::FalconPublicKey
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::asn1::SPHINCS256KeyParams
use bouncycastle::pqc::crypto::cmce::CMCEPrivateKeyParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumPrivateKeyParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumPublicKeyParameters
use bouncycastle::pqc::crypto::falcon::FalconPrivateKeyParameters
use bouncycastle::pqc::crypto::frodo::FrodoPrivateKeyParameters
use bouncycastle::pqc::crypto::hqc::HQCPrivateKeyParameters
use bouncycastle::pqc::crypto::mldsa::MLDSAPrivateKeyParameters
use bouncycastle::pqc::crypto::mldsa::MLDSAPublicKeyParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMPrivateKeyParameters
use bouncycastle::pqc::crypto::newhope::NHPrivateKeyParameters
use bouncycastle::pqc::crypto::ntru::NTRUPrivateKeyParameters
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimePrivateKeyParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimePrivateKeyParameters
use bouncycastle::pqc::crypto::saber::SABERPrivateKeyParameters
use bouncycastle::pqc::crypto::slhdsa::SLHDSAPrivateKeyParameters
use bouncycastle::pqc::crypto::sphincs::SPHINCSPrivateKeyParameters
use bouncycastle::pqc::legacy::bike::BIKEPrivateKeyParameters
use bouncycastle::pqc::legacy::picnic::PicnicPrivateKeyParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusPrivateKeyParameters
use bouncycastle::util::Pack
use std::io

class PrivateKeyInfoFactory {

    static public func createPrivateKeyInfo(privateKey: AsymmetricKeyParameter): PrivateKeyInfo {
    return createPrivateKeyInfo(privateKey, null)
    }

    static public func getBasicPQCEncoding(seed: Array<Int8>, expanded: Array<Int8>): ASN1Sequence {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(new DEROctetString(seed))
    v.append(new DEROctetString(expanded))
    return DERSequence(v)
    }

}
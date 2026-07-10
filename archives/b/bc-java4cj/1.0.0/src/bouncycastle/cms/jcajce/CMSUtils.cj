// CMSUtils.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.CMSUtils
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::iso::ISOIECObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cms::CMSAlgorithm
use bouncycastle::cms::CMSException
use bouncycastle::jcajce::util::AlgorithmParametersUtils
use bouncycastle::jcajce::util::AnnotatedPrivateKey
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorCreationException
use javax::crypto::Cipher
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::io
use std::security

class CMSUtils {

    static public func getKekSize(symWrapAlg: ASN1ObjectIdentifier): Int64 {
    // TODO: add table
    dd table        if (symWrapAlg == CMSAlgorithm.AES256_WRAP)        {
            return 32;
        }
    else if (symWrapAlg == CMSAlgorithm.AES128_WRAP)        {
            return  16;
        }
    else if (symWrapAlg == CMSAlgorithm.AES192_WRAP)        {
            return  24;
        }
    else        {
            throw new IllegalArgumentException("unknown wrap algorithm");
        }
    }

}
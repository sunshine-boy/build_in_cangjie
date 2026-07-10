// X509Util.cj — 自动翻译
// 源: org.bouncycastle.x509.X509Util
// 模块: bouncycastle::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jce::X509Principal
use bouncycastle::util::Strings
use std::collection
use std::io
use std::security

class X509Util {

    static public func creatPSSParams(hashAlgId: AlgorithmIdentifier, saltSize: Int64): RSASSAPSSparams {
    return new RSASSAPSSparams(            hashAlgId,            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, hashAlgId),            new ASN1Integer(saltSize),            new ASN1Integer(1))
    }

}
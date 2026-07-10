// X509SignatureUtil.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509SignatureUtil
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use std::security

class X509SignatureUtil {

    static public func isAbsentOrEmptyParameters(parameters: ASN1Encodable): Bool {
    return parameters == null || DERNull.INSTANCE == parameters
    }

    static public func getDigestAlgName(digestAlgOID: ASN1ObjectIdentifier): String {
    if (PKCSObjectIdentifiers.md5 == digestAlgOID) {
        return "MD5"
    }
    else if (OIWObjectIdentifiers.idSHA1 == digestAlgOID)        {
            return "SHA1";
        }
    else if (NISTObjectIdentifiers.id_sha224 == digestAlgOID)        {
            return "SHA224";
        }
    else if (NISTObjectIdentifiers.id_sha256 == digestAlgOID)        {
            return "SHA256";
        }
    else if (NISTObjectIdentifiers.id_sha384 == digestAlgOID)        {
            return "SHA384";
        }
    else if (NISTObjectIdentifiers.id_sha512 == digestAlgOID)        {
            return "SHA512";
        }
    else if (TeleTrusTObjectIdentifiers.ripemd128 == digestAlgOID)        {
            return "RIPEMD128";
        }
    else if (TeleTrusTObjectIdentifiers.ripemd160 == digestAlgOID)        {
            return "RIPEMD160";
        }
    else if (TeleTrusTObjectIdentifiers.ripemd256 == digestAlgOID)        {
            return "RIPEMD256";
        }
    else if (CryptoProObjectIdentifiers.gostR3411 == digestAlgOID)        {
            return "GOST3411";
        }
    else        {
            return digestAlgOID.getId();            
        }
    }

}
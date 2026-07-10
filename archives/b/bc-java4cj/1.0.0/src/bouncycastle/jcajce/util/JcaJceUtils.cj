// JcaJceUtils.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.JcaJceUtils
// 模块: bouncycastle::jcajce::util

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use std::io
use std::security

class JcaJceUtils {

    static public func extractParameters(params: AlgorithmParameters): ASN1Encodable {
    // we try ASN.1 explicitly first just in case and then role back to the default.
    default.        ASN1Encodable asn1Params
    try        {
            asn1Params = ASN1Primitive.fromByteArray(params.getEncoded("ASN.1"));
        }
    catch (Exception ex)        {
            asn1Params = ASN1Primitive.fromByteArray(params.getEncoded());
        }
    return asn1Params
    }

    static public func loadParameters(params: AlgorithmParameters, sParams: ASN1Encodable) {
    // we try ASN.1 explicitly first just in case and then role back to the default.
    default.        try        {
            params.init(sParams.toASN1Primitive().getEncoded(), "ASN.1");
        }
    catch (Exception ex)        {
            params.init(sParams.toASN1Primitive().getEncoded());
        }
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
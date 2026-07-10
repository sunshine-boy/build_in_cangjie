// X509SignatureUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.x509.X509SignatureUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::util::MessageDigestUtils
use bouncycastle::jce::provider::BouncyCastleProvider
use std::collection
use std::io
use std::security

class X509SignatureUtil {

    static public func isAbsentOrEmptyParameters(parameters: ASN1Encodable): Bool {
    return parameters == null || DERNull.INSTANCE == parameters
    }

    static public func getDigestAlgName(digestAlgOID: ASN1ObjectIdentifier): String {
    let name: String = MessageDigestUtils.getDigestName(digestAlgOID)
    let dIndex: Int64 = name.indexOf('-')
    if (dIndex > 0 && !name.startsWith("SHA3"))        {
            return name.slice(0, dIndex) + name.substring(dIndex + 1) {
    }
    return MessageDigestUtils.getDigestName(digestAlgOID)
    }

    static public func findAlgName(algOid: ASN1ObjectIdentifier): String {
    let prov: Provider = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME)
    if (prov != null)        {
            String algName = lookupAlg(prov, algOid);
            if (algName != null) {
        return algName;
            }
    }
    let provs: Array<Provider> = Security.getProviders()
    var i = 0
    while (i != provs.size) {
        if (prov != provs[i])            {
                String algName = lookupAlg(provs[i], algOid);
                if (algName != null) {
            return algName;
                }
        }
        i++
    }
    return algOid.getId()
    }

    static public func lookupAlg(prov: Provider, algOid: ASN1ObjectIdentifier): String {
    let algName: String = prov.getProperty("Alg.Alias.Signature." + algOid)
    if (algName != null) {
        return algName
    }
    algName = prov.getProperty("Alg.Alias.Signature.OID." + algOid)
    if (algName != null) {
        return algName
    }
    return null
    }

}
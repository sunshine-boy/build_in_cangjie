// JceKEMRecipientId.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKEMRecipientId
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x500::X500Name
use bouncycastle::cms::KEMRecipientId
use bouncycastle::jce::PrincipalUtil
use bouncycastle::jce::X509Principal
use std::math
use std::security

class JceKEMRecipientId {

    static public func extractIssuer(certificate: X509Certificate): X509Principal {
    try        {
            return PrincipalUtil.getIssuerX509Principal(certificate);
        }
    catch (Exception e)        {
            throw new IllegalStateException(e.toString());
        }
    }

    static public func convertPrincipal(issuer: X509Principal): X500Name {
    if (issuer == null) {
        return null
    }
    return X500Name.getInstance(issuer.getEncoded())
    }

}
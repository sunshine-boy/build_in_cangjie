// JceKeyTransRecipientId.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKeyTransRecipientId
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x500::X500Name
use bouncycastle::cms::KeyTransRecipientId
use bouncycastle::jce::PrincipalUtil
use bouncycastle::jce::X509Principal
use std::security

class JceKeyTransRecipientId {

    static public func extractIssuer(certificate: X509Certificate): X509Principal {
    try        {
            return PrincipalUtil.getIssuerX509Principal(certificate);
        }
    catch (CertificateEncodingException e)        {
            throw new IllegalStateException("can't extract issuer");
        }
    }

}
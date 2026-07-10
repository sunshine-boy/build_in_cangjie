// JcaSignerId.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcaSignerId
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x500::X500Name
use bouncycastle::cms::SignerId
use bouncycastle::jce::PrincipalUtil
use bouncycastle::jce::X509Principal
use std::math
use std::security

class JcaSignerId {

    static public func getPrincipal(cert: X509Certificate): X509Principal {
    try         {
             return PrincipalUtil.getIssuerX509Principal(cert);
         }
    catch (Exception e)         {
             throw new IllegalArgumentException("unable to extract principle");
         }
    }

}
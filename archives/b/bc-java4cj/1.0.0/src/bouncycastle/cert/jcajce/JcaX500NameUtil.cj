// JcaX500NameUtil.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.JcaX500NameUtil
// 模块: bouncycastle::cert::jcajce

use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::X500NameStyle
use bouncycastle::jce::PrincipalUtil
use std::security

class JcaX500NameUtil {

    static public func getIssuer(certificate: X509Certificate): X500Name {
    try{
        return X500Name.getInstance(PrincipalUtil.getIssuerX509Principal(certificate).getEncoded());
}
    catch (Exception e){
   throw new IllegalStateException(e.toString());
}
    }

    static public func getSubject(certificate: X509Certificate): X500Name {
    try{
        return X500Name.getInstance(PrincipalUtil.getSubjectX509Principal(certificate).getEncoded());
}
    catch (Exception e){
   throw new IllegalStateException(e.toString());
}
    }

}
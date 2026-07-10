// JcaX509CertificateHolderSelector.cj — 自动翻译
// 源: org.bouncycastle.cert.selector.jcajce.JcaX509CertificateHolderSelector
// 模块: bouncycastle::cert::selector::jcajce

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::Extension
use bouncycastle::cert::selector::X509CertificateHolderSelector
use bouncycastle::jce::PrincipalUtil
use bouncycastle::jce::X509Principal
use std::math
use std::security

class JcaX509CertificateHolderSelector {

    static public func convertPrincipal(issuer: X509Certificate): X500Name {
    if (issuer == null) {
        return null
    }
    try{
        return X500Name.getInstance(PrincipalUtil.getIssuerX509Principal(issuer).toASN1Primitive());
}
    catch (Exception e){
   throw new IllegalArgumentException("conversion failed: " + e.toString());
}
    }

    static public func getSubjectKeyId(cert: X509Certificate): Array<Int8> {
    let ext: Array<Int8> = cert.getExtensionValue(Extension.subjectKeyIdentifier.getId())
    if (ext != null)        {
            return ASN1OctetString.getInstance(ASN1OctetString.getInstance(ext).getOctets()).getOctets() {
    }
    else        {
            return null;
        }
    }

}
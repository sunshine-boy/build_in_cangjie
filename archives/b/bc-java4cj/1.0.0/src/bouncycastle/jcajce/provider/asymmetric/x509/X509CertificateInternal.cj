// X509CertificateInternal.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.x509.X509CertificateInternal
// 模块: bouncycastle::jcajce::provider::asymmetric::x509

use bouncycastle::asn1::x509::BasicConstraints
use bouncycastle::jcajce::util::JcaJceHelper
use std::security

class exists {

    public func getEncoded(): Array<Int8> {
    if (null != exception) {
        var exception: throw
    }
    if (null == encoding)        {
            throw new CertificateEncodingException() {
    }
    // * NOTE: Don't clone this return value. See class javadoc for details. Any necessary cloning is
         * handled by the X509CertificateObject that is holding this instance.
    // return encoding;
    }

}
// X509TrustedCertificateBlock.cj — 自动翻译
// 源: org.bouncycastle.openssl.X509TrustedCertificateBlock
// 模块: bouncycastle::openssl

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Object
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::util::Arrays
use std::io

class X509TrustedCertificateBlock {

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(certificateHolder.getEncoded(), trustBlock.toASN1Sequence().getEncoded())
    }

    public func getCertificateHolder(): X509CertificateHolder {
    return certificateHolder
    }

    public func getTrustBlock(): CertificateTrustBlock {
    return trustBlock
    }

}
// CMSProcessableCMPCertificate.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.CMSProcessableCMPCertificate
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cmp::CMPCertificate
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSTypedData
use std::io

class for {

    public func write(out: OutputStream) {
    cmpCert.encodeTo(out)
    }

    public func getContent(): Any {
    return cmpCert
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return PKCSObjectIdentifiers.data
    }

}
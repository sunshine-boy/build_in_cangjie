// DANEEntryFactory.cj — 自动翻译
// 源: org.bouncycastle.cert.dane.DANEEntryFactory
// 模块: bouncycastle::cert::dane

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::DigestCalculator

class for {

    public func createEntry(emailAddress: String, certificate: X509CertificateHolder): DANEEntry {
    return createEntry(emailAddress, DANEEntry.CERT_USAGE_ACCEPT, certificate)
    }

}
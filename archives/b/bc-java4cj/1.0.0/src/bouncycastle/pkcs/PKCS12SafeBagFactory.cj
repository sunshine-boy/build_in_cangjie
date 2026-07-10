// PKCS12SafeBagFactory.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS12SafeBagFactory
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::pkcs::ContentInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::SafeBag
use bouncycastle::cms::CMSEncryptedData
use bouncycastle::cms::CMSException
use bouncycastle::operator::InputDecryptorProvider

class PKCS12SafeBagFactory {

    public func getSafeBags(): Array<PKCS12SafeBag> {
    let safeBags: Array<PKCS12SafeBag> = Array<PKCS12SafeBag>(safeBagSeq.size)
    var i = 0
    while (i != safeBagSeq.size) {
        safeBags[i] = new PKCS12SafeBag(SafeBag.getInstance(safeBagSeq.getObjectAt(i)))
        i++
    }
    return safeBags
    }

}
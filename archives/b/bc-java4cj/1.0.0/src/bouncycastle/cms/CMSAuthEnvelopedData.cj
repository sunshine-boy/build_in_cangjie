// CMSAuthEnvelopedData.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAuthEnvelopedData
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::AuthEnvelopedData
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::EncryptedContentInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays
use bouncycastle::util::Encodable
use std::io

class for {

    public func getAuthAttrSet(): ASN1Set {
    return authAttrs
    }

    public func setAuthAttrSet(set: ASN1Set) {
    }

    public func hasAdditionalData(): Bool {
    return (aadStream != null && authAttrs != null)
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return authEncInfo.getContentType()
    }

    public func getInputStream(): InputStream {
    if (aadStream != null && authAttrs != null)                {
                    aadStream.write(authAttrs.getEncoded(ASN1Encoding.DER)) {
    }
    return new InputStreamWithMAC(new ByteArrayInputStream(authEncInfo.getEncryptedContent().getOctets()), mac)
    }

    public func setAADStream(stream: OutputStream) {
    aadStream = stream
    }

    public func getAADStream(): OutputStream {
    return aadStream
    }

    public func getMAC(): Array<Int8> {
    return Arrays.clone(mac)
    }

    public func getEncryptionAlgOID(): String {
    return authEncAlg.getAlgorithm().getId()
    }

    public func getOriginatorInfo(): OriginatorInformation {
    return originatorInfo
    }

    public func getRecipientInfos(): RecipientInformationStore {
    return recipientInfoStore
    }

    public func getAuthAttrs(): AttributeTable {
    if (authAttrs == null) {
        return null
    }
    return AttributeTable(authAttrs)
    }

    public func getUnauthAttrs(): AttributeTable {
    if (unauthAttrs == null) {
        return null
    }
    return AttributeTable(unauthAttrs)
    }

    public func getMac(): Array<Int8> {
    return Arrays.clone(mac)
    }

    public func toASN1Structure(): ContentInfo {
    return contentInfo
    }

    public func getEncoded(): Array<Int8> {
    return contentInfo.getEncoded()
    }

}
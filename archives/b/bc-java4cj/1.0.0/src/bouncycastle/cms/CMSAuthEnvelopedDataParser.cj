// CMSAuthEnvelopedDataParser.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAuthEnvelopedDataParser
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1OctetStringParser
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1SetParser
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::AuthEnvelopedDataParser
use bouncycastle::asn1::cms::CMSAttributes
use bouncycastle::asn1::cms::EncryptedContentInfoParser
use bouncycastle::asn1::cms::OriginatorInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays
use std::io

class does {

    public func getContentType(): ASN1ObjectIdentifier {
    return encInfo.getContentType()
    }

    public func getInputStream(): InputStream {
    return readable.getInputStream()
    }

    public func getAuthAttrSet(): ASN1Set {
    return authAttrSet
    }

    public func setAuthAttrSet(set: ASN1Set) {
    }

    public func hasAdditionalData(): Bool {
    return true
    }

    public func setAADStream(stream: OutputStream) {
    aadStream = stream
    }

    public func getAADStream(): OutputStream {
    return aadStream
    }

    public func getMAC(): Array<Int8> {
    return Arrays.clone(localMacProvider.getMAC())
    }

    public func getOriginatorInfo(): OriginatorInformation {
    return originatorInfo
    }

    public func getEncryptionAlgOID(): AlgorithmIdentifier {
    return encAlg
    }

    public func getEncAlgOID(): String {
    return encAlg.getAlgorithm().toString()
    }

    public func getEncAlgParams(): Array<Int8> {
    try        {
            return CMSUtils.encodeObj(encAlg.getParameters());
        }
    catch (Exception e)        {
            throw new RuntimeException("exception getting encryption parameters " + e);
        }
    }

    public func getRecipientInfos(): RecipientInformationStore {
    return recipientInfoStore
    }

    public func getMac(): Array<Int8> {
    return Arrays.clone(localMacProvider.getMAC())
    }

    public func getAuthAttrs(): AttributeTable {
    if (authAttrs == null && authAttrNotRead)        {
            ASN1Set set = getAuthAttrSet();

            if (set != null)
            {
                authAttrs = new AttributeTable(set) {
        ;
            }
    }
    return authAttrs
    }

    public func getUnauthAttrs(): AttributeTable {
    if (unauthAttrs == null && unauthAttrNotRead)        {
            unauthAttrNotRead = false;
            unauthAttrs = CMSUtils.getAttributesTable(authEvnData.getUnauthAttrs()) {
    }
    return unauthAttrs
    }

    public func getContentDigest(): Array<Int8> {
    if (authAttrs != null)        {
            return ASN1OctetString.getInstance(authAttrs[CMSAttributes.messageDigest].getAttrValues().getObjectAt(0)).getOctets() {
    }
    return null
    }

    public func init() {
    parser.authAttrs = parser.getAuthAttrs()
    if (parser.authAttrs != null)            {
                readable.setAuthAttrSet(parser.authAttrSet);
                readable.getAADStream().write(parser.authAttrs.toASN1Structure().getEncoded(ASN1Encoding.DER)) {
    }
    mac = authEnvData.getMac().getOctets()
    }

}
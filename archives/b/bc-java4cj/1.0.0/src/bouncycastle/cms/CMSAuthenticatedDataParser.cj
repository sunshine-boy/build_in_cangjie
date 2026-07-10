// CMSAuthenticatedDataParser.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAuthenticatedDataParser
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1OctetStringParser
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1SetParser
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::AuthenticatedDataParser
use bouncycastle::asn1::cms::CMSAttributes
use bouncycastle::asn1::cms::ContentInfoParser
use bouncycastle::asn1::cms::OriginatorInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use std::io

class for {

    public func getOriginatorInfo(): OriginatorInformation {
    return originatorInfo
    }

    public func getMacAlgorithm(): AlgorithmIdentifier {
    return macAlg
    }

    public func getMacAlgOID(): String {
    return macAlg.getAlgorithm().toString()
    }

    public func getMacAlgParams(): Array<Int8> {
    try        {
            return CMSUtils.encodeObj(macAlg.getParameters());
        }
    catch (Exception e)        {
            throw new RuntimeException("exception getting encryption parameters " + e);
        }
    }

    public func getRecipientInfos(): RecipientInformationStore {
    return recipientInfoStore
    }

    public func getMac(): Array<Int8> {
    if (mac == null)        {
            getAuthAttrs();
            mac = authData.getMac().getOctets() {
    }
    return Arrays.clone(mac)
    }

    public func getAuthAttrSet(): ASN1Set {
    if (authAttrs == null && authAttrNotRead)        {
            ASN1SetParser set = authData.getAuthAttrs();

            if (set != null)
            {
                authAttrSet = (ASN1Set)set.toASN1Primitive();
            }

            authAttrNotRead = false;
            secureReadable.setAuthAttrSet(authAttrSet) {
    }
    return authAttrSet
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
            unauthAttrs = CMSUtils.getAttributesTable(authData.getUnauthAttrs()) {
    }
    return unauthAttrs
    }

    public func getContentDigest(): Array<Int8> {
    if (authAttrs != null)        {
            return ASN1OctetString.getInstance(authAttrs[CMSAttributes.messageDigest].getAttrValues().getObjectAt(0)).getOctets() {
    }
    return null
    }

}
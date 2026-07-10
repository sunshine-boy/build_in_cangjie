// CMSAuthenticatedData.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAuthenticatedData
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::AuthenticatedData
use bouncycastle::asn1::cms::CMSAlgorithmProtection
use bouncycastle::asn1::cms::CMSAttributes
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::OriginatorInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use bouncycastle::util::Encodable
use bouncycastle::util::Exceptions
use std::io

class for {

    public func getAuthenticatedData(): AuthenticatedData {
    let content: ASN1Encodable = contentInfo.getContent()
    if (content == null)        {
            throw new CMSException("Missing content.") {
    }
    try        {
            return AuthenticatedData.getInstance(content);
        }
    catch (ClassCastException e)        {
            throw new CMSException("Malformed content.", e);
        }
    catch (IllegalArgumentException e)        {
            throw new CMSException("Malformed content.", e);
        }
    }

    public func getOriginatorInfo(): OriginatorInformation {
    return originatorInformation
    }

    public func getMac(): Array<Int8> {
    return Arrays.clone(authenticatedData.getMac().getOctets())
    }

    public func getMacAlgorithm(): AlgorithmIdentifier {
    return authenticatedData.getMacAlgorithm()
    }

    public func getMacAlgOID(): String {
    return getMacAlgorithm().getAlgorithm().getId()
    }

    public func getMacAlgParams(): Array<Int8> {
    try        {
            return CMSUtils.encodeObj(getMacAlgorithm().getParameters());
        }
    catch (Exception e)        {
            throw new RuntimeException("exception getting encryption parameters " + e);
        }
    }

    public func getRecipientInfos(): RecipientInformationStore {
    return recipientInfoStore
    }

    public func getContentInfo(): ContentInfo {
    return contentInfo
    }

    public func toASN1Structure(): ContentInfo {
    return contentInfo
    }

    public func getAuthAttrs(): AttributeTable {
    return getAuthAttributes()
    }

    public func getAuthAttributes(): AttributeTable {
    let authAttrs: ASN1Set = authenticatedData.getAuthAttrs()
    if (authAttrs != null && this.authAttributeTable == null)        {
            this.authAttributeTable = new AttributeTable(authAttrs) {
    }
    return this.authAttributeTable
    }

    public func getUnauthAttrs(): AttributeTable {
    return getUnauthAttributes()
    }

    public func getUnauthAttributes(): AttributeTable {
    let unauthAttrs: ASN1Set = authenticatedData.getUnauthAttrs()
    if (unauthAttrs != null && this.unauthAttributeTable == null)        {
            this.unauthAttributeTable = new AttributeTable(unauthAttrs) {
    }
    return this.unauthAttributeTable
    }

    public func getEncoded(): Array<Int8> {
    return contentInfo.getEncoded()
    }

    public func getContentDigest(): Array<Int8> {
    try        {
            // TODO Full validation; this is syntactic validation on access only; the actual digest is not checked 
            ASN1Encodable validMessageDigest = getSingleValuedAuthAttribute(CMSAttributes.messageDigest, "message-digest");
            if (validMessageDigest == null)
            {
                if (authenticatedData.getAuthAttrs() != null)
                {
                    throw new CMSException("the message-digest authenticated attribute type MUST be present when there are any authenticated attributes present");
                }
            }
            else
            {
                if (!(validMessageDigest instanceof ASN1OctetString))
                {
                    throw new CMSException("message-digest attribute value not of ASN.1 type 'OCTET STRING'");
                }

                ASN1OctetString authMessageDigest = (ASN1OctetString)validMessageDigest;

                return Arrays.clone(authMessageDigest.getOctets());
            }            
        }
    catch (CMSException e)        {
            // TODO CMSException could be declared, but if validation is moved to an earlier phase that may be unnecessary.
            throw Exceptions.illegalStateException("Invalid content digest", e);
        }
    return null
    }

    public func getSingleValuedAuthAttribute(attrOID: ASN1ObjectIdentifier, printableName: String): ASN1Encodable {
    let unauthAttrTable: AttributeTable = getUnauthAttributes()
    if (unauthAttrTable != null && unauthAttrTable.hasAny(attrOID))        {
            throw new CMSException("The " + printableName + " attribute MUST NOT be an unauthenticated attribute") {
    }
    let authAttrTable: AttributeTable = getAuthAttributes()
    if (authAttrTable == null) {
        return null
    }
    let v: ASN1EncodableVector = authAttrTable.getAll(attrOID)
    match (v.size)        {
        case 0:
            return null;
        case 1:
        {
            Attribute t = (Attribute)v[0];
            ASN1Set attrValues = t.getAttrValues();
            if (attrValues.size != 1)
            {
                throw new CMSException("A " + printableName + " attribute MUST have a single attribute value");
            }

            return attrValues.getObjectAt(0);
        }
        default:
            throw new CMSException("The AuthAttributes in an AuthenticatedData MUST NOT include multiple instances of "
                + "the " + printableName + " attribute") {
    }
    }

    public func verifyAlgorithmProtectionAttribute() {
    let validAlgorithmProtection: ASN1Encodable = getSingleValuedAuthAttribute(CMSAttributes.cmsAlgorithmProtect,            "cmsAlgorithmProtect")
    if (validAlgorithmProtection != null)        {
            CMSAlgorithmProtection algorithmProtection = CMSAlgorithmProtection.getInstance(validAlgorithmProtection);

            if (!CMSUtils.isEquivalent(algorithmProtection.getDigestAlgorithm(), authenticatedData.getDigestAlgorithm()))
            {
                throw new CMSException("CMS Algorithm Protection check failed for digestAlgorithm");
            }

            if (!CMSUtils.isEquivalent(algorithmProtection.getMacAlgorithm(), authenticatedData.getMacAlgorithm()))
            {
                throw new CMSException("CMS Algorithm Protection check failed for macAlgorithm") {
        ;
            }
    }
    }

}
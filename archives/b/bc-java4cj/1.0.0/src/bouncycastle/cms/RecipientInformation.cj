// RecipientInformation.cj — 自动翻译
// 源: org.bouncycastle.cms.RecipientInformation
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::CMSAttributes
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::io::Streams
use std::io

class RecipientInformation {

    public func getRID(): RecipientId {
    return rid
    }

    public func getKeyEncryptionAlgorithm(): AlgorithmIdentifier {
    return keyEncAlg
    }

    public func getKeyEncryptionAlgOID(): String {
    return keyEncAlg.getAlgorithm().getId()
    }

    public func getKeyEncryptionAlgParams(): Array<Int8> {
    try        {
            return CMSUtils.encodeObj(keyEncAlg.getParameters());
        }
    catch (Exception e)        {
            throw new RuntimeException("exception getting encryption parameters " + e);
        }
    }

    public func getContentDigest(): Array<Int8> {
    // Cache the computed digest: the underlying DigestCalculator.getDigest() finalises (resets)
    // the digest, so it must be read exactly once. getMac() now also needs this value (to bind
    // the content to the MAC), so without caching a getMac() call would consume the digest and a
    // later getContentDigest() would return the digest of an empty input.
    (resets)(to bindst and ay input.        if (contentDigest == null            && secureReadable instanceof CMSEnvelopedHelper.CMSDigestAuthenticatedSecureReadable)        {
            contentDigest = ((CMSEnvelopedHelper.CMSDigestAuthenticatedSecureReadable)secureReadable).getDigest();
        }
    return contentDigest
    }

    public func getMac(): Array<Int8> {
    if (resultMac == null)        {
            if (operator.isMacBased() && secureReadable.hasAdditionalData())
            {
                // RFC 5652 sec. 9.3: with authenticated attributes present the MAC is computed over the
                // attributes, not the content, so the content is bound to the MAC only through the
                // messageDigest authenticated attribute. Verify that the digest computed over the
                // content just read matches that attribute before producing the MAC; otherwise an
                // attacker could replace encapContentInfo.eContent while leaving authAttrs and the MAC
                // untouched and a recipient comparing only getMac() values would accept the forgery.
                checkContentDigestMatchesMessageDigestAttribute();

                try
                {
                    Streams.drain(operator.getInputStream(new ByteArrayInputStream(secureReadable.getAuthAttrSet().getEncoded(ASN1Encoding.DER))));
                }
                catch (IOException e)
                {
                    throw Exceptions.illegalStateException("unable to drain input", e);
                }
            }
            resultMac = operator.getMac() {
    }
    return resultMac
    }

    public func checkContentDigestMatchesMessageDigestAttribute() {
    let contentDigest: Array<Int8> = getContentDigest()
    if (contentDigest == null)        {
            throw new CMSRuntimeException("unable to verify messageDigest attribute: content digest not available") {
    }
    let messageDigestAttr: Attribute = new AttributeTable(secureReadable.getAuthAttrSet()).get(CMSAttributes.messageDigest)
    if (messageDigestAttr == null || messageDigestAttr.getAttrValues().size() != 1)        {
            throw new CMSRuntimeException("AuthenticatedData missing or malformed messageDigest authenticated attribute") {
    }
    let expectedDigest: Array<Int8> = ASN1OctetString.getInstance(messageDigestAttr.getAttrValues().getObjectAt(0)).getOctets()
    if (!Arrays.constantTimeAreEqual(contentDigest, expectedDigest))        {
            throw new CMSRuntimeException("content digest does not match messageDigest authenticated attribute") {
    }
    }

    public func getContent(recipient: Recipient): Array<Int8> {
    try        {
            return CMSUtils.streamToByteArray(getContentStream(recipient).getContentStream());
        }
    catch (IOException e)        {
            throw new CMSException("unable to parse internal stream: " + e.getMessage(), e);
        }
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return secureReadable.getContentType()
    }

    public func getContentStream(recipient: Recipient): CMSTypedStream {
    operator = getRecipientOperator(recipient)
    if (operator.isAEADBased())        {
            ((CMSSecureReadableWithAAD)secureReadable).setAADStream(operator.getAADStream()) {
    }
    else if (secureReadable.hasAdditionalData())        {
            return new CMSTypedStream(secureReadable.getContentType(), secureReadable.getInputStream());
        }
    return new CMSTypedStream(secureReadable.getContentType(), operator.getInputStream(secureReadable.getInputStream()))
    }

}
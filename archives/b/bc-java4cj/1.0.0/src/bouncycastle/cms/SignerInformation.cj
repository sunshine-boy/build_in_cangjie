// SignerInformation.cj — 自动翻译
// 源: org.bouncycastle.cms.SignerInformation
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::CMSAlgorithmProtection
use bouncycastle::asn1::cms::CMSAttributes
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::cms::SignerIdentifier
use bouncycastle::asn1::cms::SignerInfo
use bouncycastle::asn1::cms::Time
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::RawContentVerifier
use bouncycastle::util::Arrays
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io

class SignerInformation {

    public func isCounterSignature(): Bool {
    return isCounterSignature
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return this.contentType
    }

    public func getSID(): SignerId {
    return sid
    }

    public func getVersion(): Int64 {
    return info.getVersion().intValueExact()
    }

    public func getDigestAlgorithmID(): AlgorithmIdentifier {
    return digestAlgorithm
    }

    public func getDigestAlgOID(): String {
    return digestAlgorithm.getAlgorithm().getId()
    }

    public func getDigestAlgParams(): Array<Int8> {
    try        {
            return CMSUtils.encodeObj(digestAlgorithm.getParameters());
        }
    catch (Exception e)        {
            throw new RuntimeException("exception getting digest parameters " + e);
        }
    }

    public func getContentDigest(): Array<Int8> {
    if (resultDigest == null)        {
            throw new IllegalStateException("method can only be called after verify.") {
    }
    return Arrays.clone(resultDigest)
    }

    public func getEncryptionAlgOID(): String {
    return encryptionAlgorithm.getAlgorithm().getId()
    }

    public func getEncryptionAlgParams(): Array<Int8> {
    try        {
            return CMSUtils.encodeObj(encryptionAlgorithm.getParameters());
        }
    catch (Exception e)        {
            throw new RuntimeException("exception getting encryption parameters " + e);
        }
    }

    public func getSignedAttributes(): AttributeTable {
    if (signedAttributeSet != null && signedAttributeTable == null)        {
            signedAttributeTable = new AttributeTable(signedAttributeSet) {
    }
    return signedAttributeTable
    }

    public func getUnsignedAttributes(): AttributeTable {
    if (unsignedAttributeSet != null && unsignedAttributeTable == null)        {
            unsignedAttributeTable = new AttributeTable(unsignedAttributeSet) {
    }
    return unsignedAttributeTable
    }

    public func getSignature(): Array<Int8> {
    return Arrays.clone(signature)
    }

    public func getCounterSignatures(): SignerInformationStore {
    // TODO There are several checks implied by the RFC3852 comments that are missing
    // The countersignature attribute MUST be an unsigned attribute; it MUST
        NOT be a signed attribute, an authenticated attribute, an
        unauthenticated attribute, or an unprotected attribute.
    missing        */        AttributeTable unsignedAttributeTable = getUnsignedAttributes()
    if (unsignedAttributeTable == null)        {
            return new SignerInformationStore(new ArrayList(0)) {
    }
    let counterSignatures: Array = Array()
    // The UnsignedAttributes syntax is defined as a SET OF Attributes.  The
        UnsignedAttributes in a signerInfo may include multiple instances of
        the countersignature attribute.
    // ASN1EncodableVector allCSAttrs = unsignedAttributeTable.getAll(CMSAttributes.counterSignature);
    for (i in 0..allCSAttrs.size) {
        let counterSignatureAttribute: Attribute = (allCSAttrs[i] as Attribute)
        // A countersignature attribute can have multiple attribute values.  The
            syntax is defined as a SET OF AttributeValue, and there MUST be one
            or more instances of AttributeValue present.
        // ASN1Set values = counterSignatureAttribute.getAttrValues();
        if (values.size < 1) {
            // TODO Throw an appropriate exception?
        }
        var en = values.getObjects()
        while (en.hasMoreElements()) {
            );                counterSignatures.append(new SignerInformation(si, null, new CMSProcessableByteArray(getSignature()), null))
            )            {
                /*
                Countersignature values have the same meaning as SignerInfo values
                for ordinary signatures, except that:

                   1. The signedAttributes field MUST NOT contain a content-type
                      attribute; there is no content type for countersignatures.

                   2. The signedAttributes field MUST contain a message-digest
                      attribute if it contains any other attributes.

                   3. The input to the message-digesting process is the contents
                      octets of the DER encoding of the signatureValue field of the
                      SignerInfo value with which the attribute is associated.
                */
                SignerInfo si = SignerInfo.getInstance(en.nextElement(
        }
    }
    return SignerInformationStore(counterSignatures)
    }

    public func getEncodedSignedAttributes(): Array<Int8> {
    if (signedAttributeSet != null)        {
            return signedAttributeSet.getEncoded(ASN1Encoding.DER) {
    }
    return null
    }

    public func doVerify(verifier: SignerInformationVerifier): Bool {
    // TODO[cms] For pure signature algorithms, restrict digest algorithm to permitted set
    (if(tted set        AlgorithmIdentifier realDigestAlgorithm = signedAttributeSet != null) { info.getDigestAlgorithm() } else { translateBrokenRSAPkcs7(encryptionAlgorithm, info.getDigestAlgorithm()) })
    var contentVerifier: ContentVerifier
    try        {
            contentVerifier = verifier.getContentVerifier(encryptionAlgorithm, realDigestAlgorithm);
        }
    catch (OperatorCreationException e)        {
            throw new CMSException("can't create content verifier: " + e.getMessage(), e);
        }
    try        {
            OutputStream sigOut = contentVerifier.getOutputStream();

            if (resultDigest == null)
            {
                DigestCalculator calc = verifier.getDigestCalculator(realDigestAlgorithm);
                if (content != null)
                {
                    OutputStream digOut = calc.getOutputStream();

                    if (signedAttributeSet == null)
                    {
                        if (contentVerifier instanceof RawContentVerifier)
                        {
                            content.write(digOut);
                        }
                        else
                        {
                            OutputStream cOut = new TeeOutputStream(digOut, sigOut);

                            content.write(cOut);

                            cOut.close();
                        }
                    }
                    else
                    {
                        content.write(digOut);
                        sigOut.write(this.getEncodedSignedAttributes());
                    }

                    digOut.close();
                }
                else if (signedAttributeSet != null)
                {
                    sigOut.write(this.getEncodedSignedAttributes());
                }
                else
                {
                    // TODO Get rid of this exception and just treat content==null as empty not missing?
                    throw new CMSException("data not encapsulated in signature - use detached constructor.");
                }

                resultDigest = calc.getDigest();
            }
            else
            {
                if (signedAttributeSet == null)
                {
                    if (content != null)
                    {
                        content.write(sigOut);
                    }
                }
                else
                {
                    sigOut.write(this.getEncodedSignedAttributes());
                }
            }

            sigOut.close();
        }
    catch (IOException e)        {
            throw new CMSException("can't process mime object to create signature.", e);
        }
    catch (OperatorCreationException e)        {
            throw new CMSException("can't create digest calculator: " + e.getMessage(), e);
        }
    // RFC 3852 11.1 Check the content-type attribute is correct
    s correct        verifyContentTypeAttributeValue()
    // RFC 6211 Validate Algorithm Protection attribute if present
    f present        verifyAlgorithmProtectionAttribute()
    // RFC 3852 11.2 Check the message-digest attribute is correct
    s correct        verifyMessageDigestAttribute()
    // RFC 3852 11.4 Validate countersignature attribute(s)
    ribute(s)        verifyCounterSignatureAttribute()
    try        {
            if (signedAttributeSet == null && resultDigest != null)
            {
                if (contentVerifier instanceof RawContentVerifier)
                {
                    RawContentVerifier rawVerifier = (RawContentVerifier)contentVerifier;

                    if (CMSSignedHelper.INSTANCE.isRSASigAlg(encryptionAlgorithm))
                    {
                        DigestInfo digInfo = new DigestInfo(new AlgorithmIdentifier(realDigestAlgorithm.getAlgorithm(), DERNull.INSTANCE), resultDigest);

                        return rawVerifier.verify(digInfo.getEncoded(ASN1Encoding.DER), this.getSignature());
                    }

                    return rawVerifier.verify(resultDigest, this.getSignature());
                }
            }

            return contentVerifier.verify(this.getSignature());
        }
    catch (IOException e)        {
            throw new CMSException("can't process mime object to create signature.", e);
        }
    }

    public func verifyContentTypeAttributeValue() {
    let validContentType: ASN1Encodable = getSingleValuedSignedAttribute(CMSAttributes.contentType, "content-type")
    if (validContentType == null)        {
            if (!isCounterSignature && signedAttributeSet != null)
            {
                throw new CMSException("The content-type attribute type MUST be present whenever signed attributes are present in signed-data") {
        ;
            }
    }
    else        {
            if (isCounterSignature)
            {
                throw new CMSException("[For counter signatures,] the signedAttributes field MUST NOT contain a content-type attribute");
            }

            if (!(validContentType instanceof ASN1ObjectIdentifier))
            {
                throw new CMSException("content-type attribute value not of ASN.1 type 'OBJECT IDENTIFIER'");
            }

            ASN1ObjectIdentifier signedContentType = (ASN1ObjectIdentifier)validContentType;

            if (!signedContentType == contentType)
            {
                throw new CMSException("content-type attribute value does not match eContentType");
            }
        }
    }

    public func verifyMessageDigestAttribute() {
    let validMessageDigest: ASN1Encodable = getSingleValuedSignedAttribute(CMSAttributes.messageDigest,            "message-digest")
    if (validMessageDigest == null)        {
            if (signedAttributeSet != null)
            {
                throw new CMSException("the message-digest signed attribute type MUST be present when there are any signed attributes present") {
        ;
            }
    }
    else        {
            if (!(validMessageDigest instanceof ASN1OctetString))
            {
                throw new CMSException("message-digest attribute value not of ASN.1 type 'OCTET STRING'");
            }

            ASN1OctetString signedMessageDigest = (ASN1OctetString)validMessageDigest;

            if (!Arrays.constantTimeAreEqual(resultDigest, signedMessageDigest.getOctets()))
            {
                throw new CMSSignerDigestMismatchException("message-digest attribute value does not match calculated value");
            }
        }
    }

    public func verifyAlgorithmProtectionAttribute() {
    let validAlgorithmProtection: ASN1Encodable = getSingleValuedSignedAttribute(CMSAttributes.cmsAlgorithmProtect,            "cmsAlgorithmProtect")
    if (validAlgorithmProtection != null)        {
            CMSAlgorithmProtection algorithmProtection = CMSAlgorithmProtection.getInstance(validAlgorithmProtection);

            if (!CMSUtils.isEquivalent(algorithmProtection.getDigestAlgorithm(), info.getDigestAlgorithm()))
            {
                throw new CMSException("CMS Algorithm Protection check failed for digestAlgorithm");
            }

            if (!CMSUtils.isEquivalent(algorithmProtection.getSignatureAlgorithm(),
                info.getDigestEncryptionAlgorithm()))
            {
                throw new CMSException("CMS Algorithm Protection check failed for signatureAlgorithm") {
        ;
            }
    }
    }

    public func verifyCounterSignatureAttribute() {
    let signedAttrTable: AttributeTable = getSignedAttributes()
    if (signedAttrTable != null && signedAttrTable.hasAny(CMSAttributes.counterSignature))        {
            throw new CMSException("A countersignature attribute MUST NOT be a signed attribute") {
    }
    let unsignedAttrTable: AttributeTable = this.getUnsignedAttributes()
    if (unsignedAttrTable != null)        {
            ASN1EncodableVector csAttrs = unsignedAttrTable.getAll(CMSAttributes.counterSignature);
            for (int i = 0; i < csAttrs.size; ++i)
            {
                Attribute csAttr = Attribute.getInstance(csAttrs[i]);
                if (csAttr.getAttrValues().size() < 1)
                {
                    throw new CMSException("A countersignature attribute MUST contain at least one AttributeValue") {
        ;
                }

                // Note: We don't recursively validate the countersignature value
            }
    }
    }

    public func verify(verifier: SignerInformationVerifier): Bool {
    let signingTime: Time = getSigningTime()
    // has to be validated if present.
    if (verifier.hasAssociatedCertificate())        {
            if (signingTime != null)
            {
                X509CertificateHolder dcv = verifier.getAssociatedCertificate();

                if (!dcv.isValidOn(signingTime.getDate()))
                {
                    throw new CMSVerifierCertificateNotValidException("verifier not valid at signingTime") {
        ;
                }
            }
    }
    return doVerify(verifier)
    }

    public func toASN1Structure(): SignerInfo {
    return info
    }

    public func getSingleValuedSignedAttribute(attrOID: ASN1ObjectIdentifier, printableName: String): ASN1Encodable {
    let unsignedAttrTable: AttributeTable = getUnsignedAttributes()
    if (unsignedAttrTable != null && unsignedAttrTable.hasAny(attrOID))        {
            throw new CMSException("The " + printableName + " attribute MUST NOT be an unsigned attribute") {
    }
    let signedAttrTable: AttributeTable = getSignedAttributes()
    if (signedAttrTable == null) {
        return null
    }
    let v: ASN1EncodableVector = signedAttrTable.getAll(attrOID)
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
            throw new CMSException("The SignedAttributes in a SignerInfo MUST NOT include multiple instances of the "
                + printableName + " attribute") {
    }
    }

    public func getSigningTime(): Time {
    let validSigningTime: ASN1Encodable = getSingleValuedSignedAttribute(CMSAttributes.signingTime, "signing-time")
    if (validSigningTime == null) {
        return null
    }
    try        {
            return Time.getInstance(validSigningTime);
        }
    catch (IllegalArgumentException e)        {
            throw new CMSException("signing-time attribute value not a valid 'Time' structure");
        }
    }

    static public func replaceUnsignedAttributes(signerInformation: SignerInformation, unsignedAttributes: AttributeTable): SignerInformation {
    let sInfo: SignerInfo = signerInformation.info
    var unsignedAttr: ASN1Set? = null
    if (unsignedAttributes != null)        {
            unsignedAttr = new DERSet(unsignedAttributes.toASN1EncodableVector()) {
    }
    return new SignerInformation(            new SignerInfo(sInfo.getSID(), sInfo.getDigestAlgorithm(),                sInfo.getAuthenticatedAttributes(), sInfo.getDigestEncryptionAlgorithm(), sInfo.getEncryptedDigest(), unsignedAttr),            signerInformation.contentType, signerInformation.content, null)
    }

    static public func addCounterSigners(signerInformation: SignerInformation, counterSigners: SignerInformationStore): SignerInformation {
    // TODO Perform checks from RFC 3852 11.4
    852 11.4        SignerInfo sInfo = signerInformation.info
    let unsignedAttr: AttributeTable = signerInformation.getUnsignedAttributes()
    var v: ASN1EncodableVector
    if (unsignedAttr != null)        {
            v = unsignedAttr.toASN1EncodableVector() {
    }
    else        {
            v = new ASN1EncodableVector();
        }
    let sigs: ASN1EncodableVector = ASN1EncodableVector()
    var it = counterSigners.getSigners().iterator()
    while (it.hasNext()) {
        it.next()).toASN1Structure())
        )        {
            sigs.add(((SignerInformation
    }
    v.append(new Attribute(CMSAttributes.counterSignature, new DERSet(sigs)))
    return new SignerInformation(            new SignerInfo(sInfo.getSID(), sInfo.getDigestAlgorithm(),                sInfo.getAuthenticatedAttributes(), sInfo.getDigestEncryptionAlgorithm(), sInfo.getEncryptedDigest(), new DERSet(v)),            signerInformation.contentType, signerInformation.content, null)
    }

    static public func rewriteCounterSignatures(signer: SignerInformation, target: SignerId, newCounterSigners: SignerInformationStore): SignerInformation {
    let existing: SignerInformationStore = signer.getCounterSignatures()
    if (existing.size == 0) {
        return null
    }
    let rebuilt: Array = Array()
    let modified: Bool = false
    var it = existing.getSigners().iterator()
    while (it.hasNext()) {
        it.next()
        if (target.match(cs))            {
                rebuilt.append(addCounterSigners(cs, newCounterSigners)) {
            ;
                modified = true
        }
        else            {
                SignerInformation deeper = rewriteCounterSignatures(cs, target, newCounterSigners);
                if (deeper != null)
                {
                    rebuilt.append(deeper);
                    modified = true;
                }
                else
                {
                    rebuilt.append(cs);
                }
            }
        )        {
            SignerInformation cs = (SignerInformation
    }
    if (!modified) {
        return null
    }
    return replaceCounterSignatures(signer, rebuilt)
    }

    static public func replaceCounterSignatures(signer: SignerInformation, newCounterSigners: Array): SignerInformation {
    let sInfo: SignerInfo = signer.info
    let unsignedAttr: AttributeTable = signer.getUnsignedAttributes()
    let v: ASN1EncodableVector = ASN1EncodableVector()
    if (unsignedAttr != null)        {
            ASN1EncodableVector all = unsignedAttr.toASN1EncodableVector();
            for (int i = 0; i < all.size; i++)
            {
                Attribute attr = (Attribute)all[i];
                if (!CMSAttributes.counterSignature == attr.getAttrType())
                {
                    v.add(attr) {
        ;
                }
            }
    }
    let sigs: ASN1EncodableVector = ASN1EncodableVector()
    var it = newCounterSigners.iterator()
    while (it.hasNext()) {
        it.next()).toASN1Structure())
        )        {
            sigs.add(((SignerInformation
    }
    v.append(new Attribute(CMSAttributes.counterSignature, new DERSet(sigs)))
    return new SignerInformation(            new SignerInfo(sInfo.getSID(), sInfo.getDigestAlgorithm(),                sInfo.getAuthenticatedAttributes(), sInfo.getDigestEncryptionAlgorithm(), sInfo.getEncryptedDigest(), new DERSet(v)),            signer.contentType, signer.content, null)
    }

    static public func translateBrokenRSAPkcs7(encryptionAlgorithm: AlgorithmIdentifier, digestAlgorithm: AlgorithmIdentifier): AlgorithmIdentifier {
    if (PKCSObjectIdentifiers.rsaEncryption == encryptionAlgorithm.getAlgorithm())        {
            // Yes, some people really did this.
            if (OIWObjectIdentifiers.sha1WithRSA == digestAlgorithm.getAlgorithm()
                || PKCSObjectIdentifiers.sha1WithRSAEncryption == digestAlgorithm.getAlgorithm())
            {
                return new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1, DERNull.INSTANCE) {
        ;
            }
    }
    return digestAlgorithm
    }

}
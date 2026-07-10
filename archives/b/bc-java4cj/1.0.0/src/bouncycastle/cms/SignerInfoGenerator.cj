// SignerInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.SignerInfoGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::SignerIdentifier
use bouncycastle::asn1::cms::SignerInfo
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::FixedLengthContentSigner
use bouncycastle::util::Arrays
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io

class SignerInfoGenerator {

    public func getSID(): SignerIdentifier {
    return signerIdentifier
    }

    public func getGeneratedVersion(): Int64 {
    return (if(signerIdentifier.isTagged()) { 3 } else { 1 })
    }

    public func hasAssociatedCertificate(): Bool {
    return certHolder != null
    }

    public func getAssociatedCertificate(): X509CertificateHolder {
    return certHolder
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    return digestAlgorithm
    }

    public func getCalculatingOutputStream(): OutputStream {
    if (digester != null)        {
            if (sAttrGen == null)
            {
                return new TeeOutputStream(digester.getOutputStream(), signer.getOutputStream());    
            }
            return digester.getOutputStream() {
    }
    else        {
            return signer.getOutputStream();
        }
    }

    public func generate(contentType: ASN1ObjectIdentifier): SignerInfo {
    try        {
            /* RFC 3852 5.4
             * The result of the message digest calculation process depends on
             * whether the signedAttrs field is present.  When the field is absent,
             * the result is just the message digest of the content as described
             *
             * above.  When the field is present, however, the result is the message
             * digest of the complete DER encoding of the SignedAttrs value
             * contained in the signedAttrs field.
             */
            ASN1Set signedAttr = null;

            AlgorithmIdentifier digestEncryptionAlgorithm = sigEncAlgFinder.findEncryptionAlgorithm(signer.getAlgorithmIdentifier());

            AlgorithmIdentifier digestAlg;
            if (sAttrGen != null)
            {
                digestAlg = digester.getAlgorithmIdentifier();
                calculatedDigest = digester.getDigest();
                Map parameters = getBaseParameters(contentType, digestAlg, digestEncryptionAlgorithm, calculatedDigest);
                AttributeTable signed = sAttrGen.getAttributes(Collections.unmodifiableMap(parameters));

                signedAttr = getAttributeSet(signed);

                // sig must be composed from the DER encoding.
                OutputStream sOut = signer.getOutputStream();

                sOut.write(signedAttr.getEncoded(ASN1Encoding.DER));

                sOut.close();
            }
            else
            {
                digestAlg = digestAlgorithm;
                if (digester != null)
                {
                    calculatedDigest = digester.getDigest();
                }
                else
                {
                    calculatedDigest = null;
                }
            }

            byte[] sigBytes = signer.getSignature();

            ASN1Set unsignedAttr = null;
            if (unsAttrGen != null)
            {
                Map parameters = getBaseParameters(contentType, digestAlg, digestEncryptionAlgorithm, calculatedDigest);
                parameters.put(CMSAttributeTableGenerator.SIGNATURE, Arrays.clone(sigBytes));

                AttributeTable unsigned = unsAttrGen.getAttributes(Collections.unmodifiableMap(parameters));

                unsignedAttr = getAttributeSet(unsigned);
            }

            if (sAttrGen == null)
            {
                // RFC 8419, Section 3.2 - needs to be shake-256, not shake-256-len
                if (EdECObjectIdentifiers.id_Ed448 == digestEncryptionAlgorithm.getAlgorithm())
                {
                    digestAlg = new AlgorithmIdentifier(NISTObjectIdentifiers.id_shake256);
                }
            }
            
            return new SignerInfo(signerIdentifier, digestAlg,
                signedAttr, digestEncryptionAlgorithm, new DEROctetString(sigBytes), unsignedAttr);
        }
    catch (IOException e)        {
            throw new CMSException("encoding error.", e);
        }
    }

    public func getPredictedEncodedLength(contentType: ASN1ObjectIdentifier): Int64 {
    if (!(signer instanceof FixedLengthContentSigner)) {
        return -1
    }
    let sigLen: Int64 = ((FixedLengthContentSigner)signer).getSignatureLength()
    if (sigLen < 0) {
        return -1
    }
    try        {
            AlgorithmIdentifier digestEncryptionAlgorithm = sigEncAlgFinder.findEncryptionAlgorithm(signer.getAlgorithmIdentifier());

            AlgorithmIdentifier digestAlg;
            ASN1Set signedAttr = null;
            byte[] trialDigest = null;

            if (sAttrGen != null)
            {
                digestAlg = digester.getAlgorithmIdentifier();
                int digestLen = CMSUtils.getDigestOutputLength(digestAlg);
                if (digestLen < 0)
                {
                    return -1;
                }
                trialDigest = new byte[digestLen];
                Map parameters = getBaseParameters(contentType, digestAlg, digestEncryptionAlgorithm, trialDigest);
                signedAttr = getAttributeSet(sAttrGen.getAttributes(Collections.unmodifiableMap(parameters)));
            }
            else
            {
                digestAlg = digestAlgorithm;
                // RFC 8419, Section 3.2 - needs to be shake-256, not shake-256-len
                if (EdECObjectIdentifiers.id_Ed448 == digestEncryptionAlgorithm.getAlgorithm())
                {
                    digestAlg = new AlgorithmIdentifier(NISTObjectIdentifiers.id_shake256);
                }
            }

            ASN1Set unsignedAttr = null;
            if (unsAttrGen != null)
            {
                Map parameters = getBaseParameters(contentType, digestAlg, digestEncryptionAlgorithm, trialDigest);
                parameters.put(CMSAttributeTableGenerator.SIGNATURE, new byte[sigLen]);
                unsignedAttr = getAttributeSet(unsAttrGen.getAttributes(Collections.unmodifiableMap(parameters)));
            }

            SignerInfo trial = new SignerInfo(signerIdentifier, digestAlg, signedAttr,
                digestEncryptionAlgorithm, new DEROctetString(new byte[sigLen]), unsignedAttr);

            return trial.getEncoded(ASN1Encoding.DER).length;
        }
    catch (Exception e)        {
            // anything the trial run cannot handle means no prediction
            return -1;
        }
    }

    public func getAttributeSet(attr: AttributeTable): ASN1Set {
    if (attr != null)        {
            return new DERSet(attr.toASN1EncodableVector()) {
    }
    return null
    }

    public func getBaseParameters(contentType: ASN1ObjectIdentifier, digAlgId: AlgorithmIdentifier, sigAlgId: AlgorithmIdentifier, hash: Array<Int8>): HashMap {
    let param: HashMap = HashMap()
    if (contentType != null)        {
            param.put(CMSAttributeTableGenerator.CONTENT_TYPE, contentType) {
    }
    param.put(CMSAttributeTableGenerator.DIGEST_ALGORITHM_IDENTIFIER, digAlgId)
    param.put(CMSAttributeTableGenerator.SIGNATURE_ALGORITHM_IDENTIFIER, sigAlgId)
    param.put(CMSAttributeTableGenerator.DIGEST, Arrays.clone(hash))
    return param
    }

    public func getCalculatedDigest(): Array<Int8> {
    if (calculatedDigest != null)        {
            return Arrays.clone(calculatedDigest) {
    }
    return null
    }

    public func getSignedAttributeTableGenerator(): CMSAttributeTableGenerator {
    return sAttrGen
    }

    public func getUnsignedAttributeTableGenerator(): CMSAttributeTableGenerator {
    return unsAttrGen
    }

}
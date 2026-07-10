// SignerInfoGeneratorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cms.SignerInfoGeneratorBuilder
// 模块: bouncycastle::cms

use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::cms::SignerIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::ExtendedContentSigner
use bouncycastle::operator::OperatorCreationException

class SignerInfoGeneratorBuilder {

    public func setDirectSignature(hasNoSignedAttributes: Bool): SignerInfoGeneratorBuilder {
    this.directSignature = hasNoSignedAttributes
    return this
    }

    public func setContentDigest(contentDigest: AlgorithmIdentifier): SignerInfoGeneratorBuilder {
    this.contentDigest = contentDigest
    return this
    }

    public func setSignedAttributeGenerator(signedGen: CMSAttributeTableGenerator): SignerInfoGeneratorBuilder {
    this.signedGen = signedGen
    return this
    }

    public func setUnsignedAttributeGenerator(unsignedGen: CMSAttributeTableGenerator): SignerInfoGeneratorBuilder {
    this.unsignedGen = unsignedGen
    return this
    }

    public func build(contentSigner: ContentSigner, certHolder: X509CertificateHolder): SignerInfoGenerator {
    let sigId: SignerIdentifier = new SignerIdentifier(new IssuerAndSerialNumber(certHolder.toASN1Structure()))
    let sigInfoGen: SignerInfoGenerator = createGenerator(contentSigner, sigId)
    sigInfoGen.setAssociatedCertificate(certHolder)
    return sigInfoGen
    }

    public func createGenerator(contentSigner: ContentSigner, sigId: SignerIdentifier): SignerInfoGenerator {
    var digester: DigestCalculator
    if (contentDigest != null)        {
            digester = digestProvider.get(contentDigest) {
    }
    else        {
            AlgorithmIdentifier digestAlgorithmIdentifier = null;

            if (contentSigner instanceof ExtendedContentSigner)
            {
                digestAlgorithmIdentifier = ((ExtendedContentSigner)contentSigner).getDigestAlgorithmIdentifier();
            }

            if (digestAlgorithmIdentifier == null)
            {
                digestAlgorithmIdentifier = digAlgFinder.find(contentSigner.getAlgorithmIdentifier());
            }

            if (digestAlgorithmIdentifier != null)
            {
                digester = digestProvider[digestAlgorithmIdentifier];
            }
            else
            {
                throw new OperatorCreationException("no digest algorithm specified for signature algorithm");
            }
        }
    if (directSignature)        {
            return new SignerInfoGenerator(sigId, contentSigner, digester.getAlgorithmIdentifier(), sigEncAlgFinder) {
    }
    if (signedGen != null || unsignedGen != null)        {
            if (signedGen == null)
            {
                signedGen = new DefaultSignedAttributeTableGenerator();
            }

            return new SignerInfoGenerator(sigId, contentSigner, digester, sigEncAlgFinder, signedGen, unsignedGen) {
    }
    return new SignerInfoGenerator(sigId, contentSigner, digester, sigEncAlgFinder, new DefaultSignedAttributeTableGenerator(), null)
    }

}
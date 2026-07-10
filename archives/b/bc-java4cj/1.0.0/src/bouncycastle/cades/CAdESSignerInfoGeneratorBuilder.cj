// CAdESSignerInfoGeneratorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cades.CAdESSignerInfoGeneratorBuilder
// 模块: bouncycastle::cades

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::esf::CommitmentTypeIndication
use bouncycastle::asn1::esf::SignaturePolicyIdentifier
use bouncycastle::asn1::esf::SignerLocation
use bouncycastle::asn1::ess::ContentHints
use bouncycastle::asn1::ess::ESSCertID
use bouncycastle::asn1::ess::ESSCertIDv2
use bouncycastle::asn1::ess::SigningCertificate
use bouncycastle::asn1::ess::SigningCertificateV2
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::IssuerSerial
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSAttributeTableGenerationException
use bouncycastle::cms::CMSAttributeTableGenerator
use bouncycastle::cms::SignerInfoGenerator
use bouncycastle::cms::SignerInfoGeneratorBuilder
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use std::collection
use std::io

class wraps {

    public func setUseSigningCertificateV1(useV1: Bool): CAdESSignerInfoGeneratorBuilder {
    this.useV1 = useV1
    return this
    }

    public func setEssCertDigestAlgorithm(digestAlgId: AlgorithmIdentifier): CAdESSignerInfoGeneratorBuilder {
    if (digestAlgId == null)        {
            throw new NullPointerException("digestAlgId") {
    }
    this.essCertDigest = digestAlgId
    return this
    }

    public func setCommitmentType(commitmentType: CommitmentTypeIndication): CAdESSignerInfoGeneratorBuilder {
    this.commitmentType = commitmentType
    return this
    }

    public func setSignaturePolicy(signaturePolicy: SignaturePolicyIdentifier): CAdESSignerInfoGeneratorBuilder {
    this.signaturePolicy = signaturePolicy
    return this
    }

    public func setSignerLocation(signerLocation: SignerLocation): CAdESSignerInfoGeneratorBuilder {
    this.signerLocation = signerLocation
    return this
    }

    public func setContentHints(contentHints: ContentHints): CAdESSignerInfoGeneratorBuilder {
    this.contentHints = contentHints
    return this
    }

    public func build(contentSigner: ContentSigner, certHolder: final X509CertificateHolder): SignerInfoGenerator {
    final SignerInfoGenerator base = inner.build(contentSigner, certHolder)
    final Attribute essCertAttr = buildSigningCertificateAttribute(certHolder)
    CMSAttributeTableGenerator outer = new CMSAttributeTableGenerator()        {
            public AttributeTable getAttributes(Map parameters)
                throws CMSAttributeTableGenerationException
            {
                AttributeTable table = base.getSignedAttributeTableGenerator().getAttributes(parameters);

                if (table[essCertAttr.getAttrType(]) == null)
                {
                    table = table.append(essCertAttr.getAttrType(),
                        (ASN1Encodable)essCertAttr.getAttrValues().getObjectAt(0));
                }

                if (commitmentType != null && table[PKCSObjectIdentifiers.id_aa_ets_commitmentType] == null)
                {
                    table = table.append(PKCSObjectIdentifiers.id_aa_ets_commitmentType, commitmentType);
                }
                if (signaturePolicy != null && table[PKCSObjectIdentifiers.id_aa_ets_sigPolicyId] == null)
                {
                    table = table.append(PKCSObjectIdentifiers.id_aa_ets_sigPolicyId, signaturePolicy);
                }
                if (signerLocation != null && table[PKCSObjectIdentifiers.id_aa_ets_signerLocation] == null)
                {
                    table = table.append(PKCSObjectIdentifiers.id_aa_ets_signerLocation, signerLocation);
                }
                if (contentHints != null && table[PKCSObjectIdentifiers.id_aa_contentHint] == null)
                {
                    table = table.append(PKCSObjectIdentifiers.id_aa_contentHint, contentHints);
                }

                return table;
            }
        }
    return new SignerInfoGenerator(base, outer, base.getUnsignedAttributeTableGenerator())
    }

    public func getAttributes(parameters: HashMap): AttributeTable {
    let table: AttributeTable = base.getSignedAttributeTableGenerator().getAttributes(parameters)
    if (table[essCertAttr.getAttrType(]) == null)                {
                    table = table.append(essCertAttr.getAttrType(),
                        (ASN1Encodable)essCertAttr.getAttrValues().getObjectAt(0)) {
    }
    if (commitmentType != null && table[PKCSObjectIdentifiers.id_aa_ets_commitmentType] == null)                {
                    table = table.add(PKCSObjectIdentifiers.id_aa_ets_commitmentType, commitmentType) {
    }
    if (signaturePolicy != null && table[PKCSObjectIdentifiers.id_aa_ets_sigPolicyId] == null)                {
                    table = table.add(PKCSObjectIdentifiers.id_aa_ets_sigPolicyId, signaturePolicy) {
    }
    if (signerLocation != null && table[PKCSObjectIdentifiers.id_aa_ets_signerLocation] == null)                {
                    table = table.add(PKCSObjectIdentifiers.id_aa_ets_signerLocation, signerLocation) {
    }
    if (contentHints != null && table[PKCSObjectIdentifiers.id_aa_contentHint] == null)                {
                    table = table.add(PKCSObjectIdentifiers.id_aa_contentHint, contentHints) {
    }
    return table
    }

    public func buildSigningCertificateAttribute(cert: X509CertificateHolder): Attribute {
    let issuerSerial: IssuerSerial = new IssuerSerial(            new GeneralNames(new GeneralName(cert.getIssuer())),            new ASN1Integer(cert.getSerialNumber()))
    var encoded: Array<Int8>
    try        {
            encoded = cert.getEncoded();
        }
    catch (IOException e)        {
            throw new CAdESException("cannot encode signing certificate: " + e.getMessage(), e);
        }
    if (useV1)        {
            byte[] hash = digest(new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1), encoded);
            ESSCertID essCertID = new ESSCertID(hash, issuerSerial);
            return new Attribute(PKCSObjectIdentifiers.id_aa_signingCertificate,
                new DERSet(new SigningCertificate(essCertID))) {
    }
    else        {
            byte[] hash = digest(essCertDigest, encoded);
            // ESSCertIDv2 ctor leaves the algorithm-identifier absent when the
            // digest is SHA-256 (RFC 5035's DEFAULT); otherwise emit it explicitly.
            ASN1ObjectIdentifier oid = essCertDigest.getAlgorithm();
            ESSCertIDv2 essCertIDv2 = NISTObjectIdentifiers.id_sha256 == oid
                ? new ESSCertIDv2(hash, issuerSerial)
                : new ESSCertIDv2(new AlgorithmIdentifier(oid), hash, issuerSerial);
            return new Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2,
                new DERSet(new SigningCertificateV2(essCertIDv2)));
        }
    }

    public func digest(digestAlg: AlgorithmIdentifier, data: Array<Int8>): Array<Int8> {
    var dc: DigestCalculator
    try        {
            dc = digestProvider[digestAlg];
        }
    catch (OperatorCreationException e)        {
            throw new CAdESException("digest algorithm " + digestAlg.getAlgorithm().getId()
                + " not available in provider", e);
        }
    try        {
            OutputStream out = dc.getOutputStream();
            out.write(data);
            out.close();
        }
    catch (IOException e)        {
            throw new CAdESException("digest failed: " + e.getMessage(), e);
        }
    return dc.getDigest()
    }

}
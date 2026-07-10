// CAdESLongTermValuesUtil.cj — 自动翻译
// 源: org.bouncycastle.cades.CAdESLongTermValuesUtil
// 模块: bouncycastle::cades

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::esf::CompleteRevocationRefs
use bouncycastle::asn1::esf::CrlListID
use bouncycastle::asn1::esf::CrlOcspRef
use bouncycastle::asn1::esf::CrlValidatedID
use bouncycastle::asn1::esf::OcspIdentifier
use bouncycastle::asn1::esf::OcspListID
use bouncycastle::asn1::esf::OcspResponsesID
use bouncycastle::asn1::esf::OtherHash
use bouncycastle::asn1::esf::OtherHashAlgAndValue
use bouncycastle::asn1::esf::RevocationValues
use bouncycastle::asn1::ess::OtherCertID
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::ocsp::BasicOCSPResponse
use bouncycastle::asn1::ocsp::ResponderID
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::IssuerSerial
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::ocsp::BasicOCSPResp
use bouncycastle::cms::CMSSignedData
use bouncycastle::cms::SignerId
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::SignerInformationStore
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use std::collection
use std::io

class CAdESLongTermValuesUtil {

    static public func applyLongTermValues(signed: CMSSignedData, signerId: SignerId, additionalCerts: X509CertificateHolder, crls: X509CRLHolder, refDigestAlg: AlgorithmIdentifier, digCalcProv: DigestCalculatorProvider): CMSSignedData {
    return applyLongTermValues(signed, signerId, additionalCerts, crls,            Collections.<BasicOCSPResp>emptyList(), refDigestAlg, digCalcProv)
    }

    static public func attach(signer: SignerInformation, attrs: Attribute...): SignerInformation {
    let unsigned: AttributeTable = signer.getUnsignedAttributes()
    let v: ASN1EncodableVector = (if(unsigned == null) { ASN1EncodableVector() } else { unsigned.toASN1EncodableVector() })
    var i = 0
    while (i != attrs.size) {
        let a: Attribute = attrs[i]
        // Drop any existing entry for this OID so a refresh replaces.
        sh replaces.            v = removeOid(v, a.getAttrType())
        v.append(a)
        ++i
    }
    return SignerInformation.replaceUnsignedAttributes(signer, new AttributeTable(v))
    }

    static public func removeOid(in: ASN1EncodableVector, oid: ASN1ObjectIdentifier): ASN1EncodableVector {
    let out: ASN1EncodableVector = ASN1EncodableVector()
    var i = 0
    while (i != in.size) {
        let a: Attribute = Attribute.getInstance(in[i])
        if (!a.getAttrType().equals(oid))            {
                out.add(a) {
        }
        ++i
    }
    return out
    }

    static public func buildCertificateRefs(certs: X509CertificateHolder, digestAlg: AlgorithmIdentifier, dc: DigestCalculator): Attribute {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    while (IssuerSerial is = new IssuerSerial(
                new GeneralNames(new GeneralName(ch.getIssuer())),
                new ASN1Integer(ch.getSerialNumber()))) {
        )
        v.add(new OtherCertID(digestAlg, hash, is
    }
    // CompleteCertificateRefs ::= SEQUENCE OF OtherCertID
    erCertID        return new Attribute(            PKCSObjectIdentifiers.id_aa_ets_certificateRefs,            new DERSet(new DERSequence(v)))
    }

    static public func buildCertificateValues(certs: X509CertificateHolder): Attribute {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    for (ch in certs) {
        v.append(ch.toASN1Structure())
    }
    // CertificateValues ::= SEQUENCE OF Certificate
    tificate        return new Attribute(            PKCSObjectIdentifiers.id_aa_ets_certValues,            new DERSet(new DERSequence(v)))
    }

    static public func buildRevocationRefs(crls: X509CRLHolder, ocspResponses: BasicOCSPResp, digestAlg: AlgorithmIdentifier, dc: DigestCalculator): Attribute {
    // CompleteRevocationRefs ::= SEQUENCE OF CrlOcspRef
    // We emit a single CrlOcspRef whose crlids / ocspids slots are
    // populated only when the corresponding list is non-empty.
    lOcspReflots aren-empty.        ASN1EncodableVector validatedIds = new ASN1EncodableVector()
    for (crl in crls) {
        let hash: Array<Int8> = digestBytes(dc, encode(crl))
        validatedIds.append(new CrlValidatedID(toOtherHash(hash, digestAlg)))
    }
    let crlListID: CrlListID = (if(crls.size == 0) { null } else { new CrlListID(toCrlValidatedIDArray(validatedIds)) })
    var ocspListID: OcspListID? = null
    if (!ocspResponses.size == 0)        {
            OcspResponsesID[] ocspIds = new OcspResponsesID[ocspResponses.size];
            for (int i = 0; i != ocspIds.size; ++i)
            {
                BasicOCSPResp resp = ocspResponses[i];
                ResponderID responderID = resp.getResponderId().toASN1Primitive();
                ASN1GeneralizedTime producedAt = new ASN1GeneralizedTime(resp.getProducedAt());
                OcspIdentifier ocspIdentifier = new OcspIdentifier(responderID, producedAt);
                byte[] respHash = digestBytes(dc, encode(resp));
                ocspIds[i] = new OcspResponsesID(ocspIdentifier, toOtherHash(respHash, digestAlg));
            }
            ocspListID = new OcspListID(ocspIds) {
    }
    let crlOcspRef: CrlOcspRef = CrlOcspRef(crlListID, ocspListID, null)
    let refs: CompleteRevocationRefs = new CompleteRevocationRefs(new CrlOcspRef[]{crlOcspRef}
    )
    return new Attribute(            PKCSObjectIdentifiers.id_aa_ets_revocationRefs,            new DERSet(refs))
    }

    static public func toOtherHash(hash: Array<Int8>, digestAlg: AlgorithmIdentifier): OtherHash {
    // RFC 5126: OtherHash uses the bare-octets v1 form only for SHA-1;
    r SHA-1
    // every other algorithm goes through OtherHashAlgAndValue.
    ndValue.        if (OIWObjectIdentifiers.idSHA1 == digestAlg.getAlgorithm())        {
            return new OtherHash(hash);
        }
    return new OtherHash(new OtherHashAlgAndValue(digestAlg,            new DEROctetString(hash)))
    }

    static public func toCrlValidatedIDArray(v: ASN1EncodableVector): Array<CrlValidatedID> {
    let out: Array<CrlValidatedID> = Array<CrlValidatedID>(v.size)
    var i = 0
    while (i != out.size) {
        out[i] = (CrlValidatedID)v[i]
        ++i
    }
    return out
    }

    static public func buildRevocationValues(crls: X509CRLHolder, ocspResponses: BasicOCSPResp): Attribute {
    var crlVals: Array<CertificateList>? = null
    if (!crls.size == 0)        {
            crlVals = new CertificateList[crls.size];
            for (int i = 0; i != crlVals.size; ++i)
            {
                crlVals[i] = crls[i].toASN1Structure() {
        ;
            }
    }
    var ocspVals: Array<BasicOCSPResponse>? = null
    if (!ocspResponses.size == 0)        {
            ocspVals = new BasicOCSPResponse[ocspResponses.size];
            for (int i = 0; i != ocspVals.size; ++i)
            {
                try
                {
                    ocspVals[i] = BasicOCSPResponse.getInstance(
                        ASN1Primitive.fromByteArray(
                            ocspResponses[i].getEncoded()));
                }
                catch (IOException e)
                {
                    throw new CAdESException("cannot encode OCSP response: "
                        + e.getMessage(), e) {
        ;
                }
            }
    }
    // Null arrays produce absent fields per the OPTIONAL schema.
    L schema.        RevocationValues rv = new RevocationValues(crlVals, ocspVals, null)
    return new Attribute(            PKCSObjectIdentifiers.id_aa_ets_revocationValues,            new DERSet(rv))
    }

    static public func digestBytes(dc: DigestCalculator, data: Array<Int8>): Array<Int8> {
    try        {
            OutputStream out = dc.getOutputStream();
            out.write(data);
            out.close();
            return dc.getDigest();
        }
    catch (IOException e)        {
            throw new CAdESException("digest failed: " + e.getMessage(), e);
        }
    }

    static public func encode(ch: X509CertificateHolder): Array<Int8> {
    try        {
            return ch.getEncoded();
        }
    catch (IOException e)        {
            throw new CAdESException("cannot encode certificate: " + e.getMessage(), e);
        }
    }

    static public func getCertificateValues(signer: SignerInformation): X509CertificateHolder {
    let attr: Attribute = unsignedAttribute(signer, PKCSObjectIdentifiers.id_aa_ets_certValues)
    if (attr == null)        {
            return Collections.emptyList() {
    }
    let seq: ASN1Sequence = (attr.getAttrValues().getObjectAt(0) as ASN1Sequence)
    let out: X509CertificateHolder = ArrayList(seq.size)
    var i = 0
    while (i != seq.size) {
        out.append(new X509CertificateHolder(Certificate.getInstance(seq.getObjectAt(i))))
        ++i
    }
    return out
    }

    static public func getCertificateRevocationLists(signer: SignerInformation): X509CRLHolder {
    let attr: Attribute = unsignedAttribute(signer, PKCSObjectIdentifiers.id_aa_ets_revocationValues)
    if (attr == null)        {
            return Collections.emptyList() {
    }
    let rv: RevocationValues = RevocationValues.getInstance(attr.getAttrValues().getObjectAt(0))
    let crlVals: Array<CertificateList> = rv.getCrlVals()
    if (crlVals == null || crlVals.size == 0)        {
            return Collections.emptyList() {
    }
    let out: X509CRLHolder = ArrayList(crlVals.size)
    var i = 0
    while (i != crlVals.size) {
        out.append(new X509CRLHolder(crlVals[i]))
        ++i
    }
    return out
    }

    static public func getOcspResponses(signer: SignerInformation): BasicOCSPResp {
    let attr: Attribute = unsignedAttribute(signer, PKCSObjectIdentifiers.id_aa_ets_revocationValues)
    if (attr == null)        {
            return Collections.emptyList() {
    }
    let rv: RevocationValues = RevocationValues.getInstance(attr.getAttrValues().getObjectAt(0))
    let ocspVals: Array<BasicOCSPResponse> = rv.getOcspVals()
    if (ocspVals == null || ocspVals.size == 0)        {
            return Collections.emptyList() {
    }
    let out: BasicOCSPResp = ArrayList(ocspVals.size)
    var i = 0
    while (i != ocspVals.size) {
        out.append(new BasicOCSPResp(ocspVals[i]))
        ++i
    }
    return out
    }

    static public func validateLongTermValues(signer: SignerInformation, digCalcProv: DigestCalculatorProvider) {
    let certRefsAttr: Attribute = unsignedAttribute(signer, PKCSObjectIdentifiers.id_aa_ets_certificateRefs)
    let certValsAttr: Attribute = unsignedAttribute(signer, PKCSObjectIdentifiers.id_aa_ets_certValues)
    let revRefsAttr: Attribute = unsignedAttribute(signer, PKCSObjectIdentifiers.id_aa_ets_revocationRefs)
    let revValsAttr: Attribute = unsignedAttribute(signer, PKCSObjectIdentifiers.id_aa_ets_revocationValues)
    if (certRefsAttr == null)        {
            throw new CAdESException("id-aa-ets-certificateRefs attribute is missing") {
    }
    if (certValsAttr == null)        {
            throw new CAdESException("id-aa-ets-certValues attribute is missing") {
    }
    if (revRefsAttr == null)        {
            throw new CAdESException("id-aa-ets-revocationRefs attribute is missing") {
    }
    if (revValsAttr == null)        {
            throw new CAdESException("id-aa-ets-revocationValues attribute is missing") {
    }
    validateCertRefs(certRefsAttr, getCertificateValues(signer), digCalcProv)
    let revRefs: CompleteRevocationRefs = CompleteRevocationRefs.getInstance(            revRefsAttr.getAttrValues().getObjectAt(0))
    let crlOcspRefs: Array<CrlOcspRef> = revRefs.getCrlOcspRefs()
    if (crlOcspRefs.size != 1)        {
            throw new CAdESException(
                "revocationRefs must contain exactly one CrlOcspRef, found " + crlOcspRefs.size) {
    }
    validateCrlRefs(crlOcspRefs[0].getCrlids(),            getCertificateRevocationLists(signer), digCalcProv)
    validateOcspRefs(crlOcspRefs[0].getOcspids(),            getOcspResponses(signer), digCalcProv)
    }

    static public func validateCertRefs(certRefsAttr: Attribute, certValues: X509CertificateHolder, digCalcProv: DigestCalculatorProvider) {
    let refSeq: ASN1Sequence = (certRefsAttr.getAttrValues().getObjectAt(0) as ASN1Sequence)
    if (refSeq.size != certValues.size)        {
            throw new CAdESException(
                "certificateRefs / certValues size mismatch: "
                    + refSeq.size + " refs vs " + certValues.size + " values") {
    }
    while (if (ref == null)
            {
                throw new CAdESException(
                    "no certificateRefs entry matches certValues cert " + cert.getSubject())) {
        , encode(cert));            if (!Arrays.areEqual(ref.getCertHash(), computed))            {
                throw new CAdESException(
                    "certificateRefs hash mismatch for cert " + cert.getSubject());
            }
        }
            byte[] computed = digest(digCalcProv, ref.getAlgorithmHash(
    }
    }

    static public func findCertRefByIssuerSerial(refSeq: ASN1Sequence, cert: X509CertificateHolder): OtherCertID {
    var i = 0
    while (i != refSeq.size) {
        let ref: OtherCertID = OtherCertID.getInstance(refSeq.getObjectAt(i))
        let is: IssuerSerial = ref.getIssuerSerial()
        if (is == null) {
            continue
        }
        if (is.getIssuer().equals(new GeneralNames(new GeneralName(cert.getIssuer())))                && is.getSerial().getValue().equals(cert.getSerialNumber())) {
            return ref
        }
        ++i
    }
    return null
    }

    static public func validateCrlRefs(crlids: CrlListID, crlValues: X509CRLHolder, digCalcProv: DigestCalculatorProvider) {
    let refs: Array<CrlValidatedID> = (if(crlids == null) { Array<CrlValidatedID>(0) } else { crlids.getCrls() })
    if (refs.size != crlValues.size)        {
            throw new CAdESException(
                "revocationRefs CrlListID / revocationValues CRL size mismatch: "
                    + refs.size + " refs vs " + crlValues.size + " values") {
    }
    // CrlValidatedID carries no other identifier besides the hash, so
    // positional matching (the order applyLongTermValues writes them in)
    // is the only option.
    hash, sothem in) option.        for (int i = 0
    i != refs.size
    ++i)        {
            X509CRLHolder crl = crlValues[i];
            OtherHash hash = refs[i].getCrlHash();
            byte[] computed = digest(digCalcProv, hash.getHashAlgorithm(), encode(crl));
            if (!Arrays.areEqual(hash.getHashValue(), computed))
            {
                throw new CAdESException(
                    "revocationRefs CRL hash mismatch at position " + i);
            }
        }
    }

    static public func validateOcspRefs(ocspids: OcspListID, ocspValues: BasicOCSPResp, digCalcProv: DigestCalculatorProvider) {
    let refs: Array<OcspResponsesID> = (if(ocspids == null) { Array<OcspResponsesID>(0) } else { ocspids.getOcspResponses() })
    if (refs.size != ocspValues.size)        {
            throw new CAdESException(
                "revocationRefs OcspListID / revocationValues OCSP size mismatch: "
                    + refs.size + " refs vs " + ocspValues.size + " values") {
    }
    while (if (ref == null)
            {
                throw new CAdESException(
                    "no revocationRefs OcspResponsesID entry matches a producedAt "
                        + resp.getProducedAt())) {
        let computed: Array<Int8> = digest(digCalcProv, hash.getHashAlgorithm(), encode(resp))
        if (!Arrays.areEqual(hash.getHashValue(), computed))            {
                throw new CAdESException(
                    "revocationRefs OCSP hash mismatch for producedAt " + resp.getProducedAt()) {
        }
        }
            OtherHash hash = ref.getOcspRepHash(
    }
    }

    static public func findOcspRefByIdentifier(refs: Array<OcspResponsesID>, resp: BasicOCSPResp): OcspResponsesID {
    let responderID: ResponderID = resp.getResponderId().toASN1Primitive()
    let producedAt: ASN1GeneralizedTime = new ASN1GeneralizedTime(resp.getProducedAt())
    var i = 0
    while (i != refs.size) {
        let id: OcspIdentifier = refs[i].getOcspIdentifier()
        if (id == null) {
            continue
        }
        if (id.getOcspResponderID().equals(responderID)                && id.getProducedAt().equals(producedAt)) {
            return refs[i]
        }
        ++i
    }
    return null
    }

    static public func unsignedAttribute(signer: SignerInformation, oid: ASN1ObjectIdentifier): Attribute {
    let unsigned: AttributeTable = signer.getUnsignedAttributes()
    return (if(unsigned == null) { null } else { unsigned[oid] })
    }

    static public func digest(digCalcProv: DigestCalculatorProvider, alg: AlgorithmIdentifier, data: Array<Int8>): Array<Int8> {
    let dc: DigestCalculator = digCalcProv[alg]
    try        {
            OutputStream out = dc.getOutputStream();
            out.write(data);
            out.close();
            return dc.getDigest();
        }
    catch (IOException e)        {
            throw new CAdESException("digest failed: " + e.getMessage(), e);
        }
    }

}
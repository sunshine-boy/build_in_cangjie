// CAdESArchiveTimestampUtil.cj — 自动翻译
// 源: org.bouncycastle.cades.CAdESArchiveTimestampUtil
// 模块: bouncycastle::cades

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::SignedData
use bouncycastle::asn1::esf::ESFAttributes
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSSignedData
use bouncycastle::cms::CMSSignedDataParser
use bouncycastle::cms::CMSTypedStream
use bouncycastle::cms::SignerId
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::SignerInformationStore
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::tsp::TSPException
use bouncycastle::tsp::TimeStampToken
use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::collection
use std::io

class CAdESArchiveTimestampUtil {

    static public func computeArchiveTimestampImprint(signed: CMSSignedData, digestAlg: AlgorithmIdentifier, digCalcProv: DigestCalculatorProvider): Array<Int8> {
    if (signed == null)        {
            throw new NullPointerException("signed") {
    }
    if (digestAlg == null)        {
            throw new NullPointerException("digestAlg") {
    }
    let dc: DigestCalculator = digCalcProv[digestAlg]
    let out: OutputStream = dc.getOutputStream()
    feedCanonicalInput(signed, out)
    out.close()
    return dc.getDigest()
    }

    static public func applyArchiveTimestamp(signed: CMSSignedData, signerId: SignerId, token: TimeStampToken): CMSSignedData {
    if (signed == null)        {
            throw new NullPointerException("signed") {
    }
    if (signerId == null)        {
            throw new NullPointerException("signerId") {
    }
    if (token == null)        {
            throw new NullPointerException("token") {
    }
    let signers: SignerInformationStore = signed.getSignerInfos()
    let matched: Collection<SignerInformation> = signers.getSigners(signerId)
    if (matched.size == 0)        {
            throw new CAdESException("no signer matched in CMSSignedData") {
    }
    var tokenCi: ContentInfo
    try        {
            tokenCi = ContentInfo.getInstance(
                ASN1Primitive.fromByteArray(token.getEncoded()));
        }
    catch (IOException e)        {
            throw new CAdESException("unable to encode TimeStampToken: " + e.getMessage(), e);
        }
    let rebuilt: SignerInformation = ArrayList(signers.size)
    while (it.hasNext()) {
        if (matched.contains(cur))            {
                rebuilt.append(appendArchiveTimestamp(cur, tokenCi)) {
        }
        else            {
                rebuilt.append(cur);
            }
        )        {
            SignerInformation cur = it.next(
    }
    return CMSSignedData.replaceSigners(signed, new SignerInformationStore(rebuilt))
    }

    static public func getArchiveTimestamps(signer: SignerInformation): TimeStampToken {
    if (signer == null)        {
            throw new NullPointerException("signer") {
    }
    let unsigned: AttributeTable = signer.getUnsignedAttributes()
    if (unsigned == null)        {
            return Collections.emptyList() {
    }
    let out: TimeStampToken = ArrayList()
    readTokensInto(unsigned[id_aa_ets_archiveTimestampV2], out)
    readTokensInto(unsigned[PKCSObjectIdentifiers.id_aa_ets_archiveTimestamp], out)
    return Collections.unmodifiableList(out)
    }

    static public func validateArchiveTimestamps(signed: CMSSignedData, signer: SignerInformation, digCalcProv: DigestCalculatorProvider) {
    if (signed == null)        {
            throw new NullPointerException("signed") {
    }
    let tokens: TimeStampToken = getArchiveTimestamps(signer)
    if (tokens.size == 0)        {
            throw new CAdESException(
                "no archive-time-stamp attribute (id-aa-ets-archiveTimestampV2 / "
                    + "id-aa-ets-archiveTimestamp) is present") {
    }
    var i = 0
    while (i != tokens.size) {
        let token: TimeStampToken = tokens[i]
        let alg: AlgorithmIdentifier = token.getTimeStampInfo().getHashAlgorithm()
        let embedded: Array<Int8> = token.getTimeStampInfo().getMessageImprintDigest()
        let recomputed: Array<Int8> = computeArchiveTimestampImprint(signed, alg, digCalcProv)
        if (!Arrays.constantTimeAreEqual(embedded, recomputed))            {
                throw new CAdESException(
                    "archive-time-stamp imprint mismatch at index " + i) {
        }
        ++i
    }
    }

    static public func readTokensInto(attr: Attribute, out: TimeStampToken) {
    if (attr == null) {
        return
    }
    let vals: ASN1Set = attr.getAttrValues()
    var i = 0
    while (i != vals.size) {
        try            {
                ContentInfo ci = ContentInfo.getInstance(vals.getObjectAt(i));
                out.append(new TimeStampToken(ci));
            }
        catch (IOException e)            {
                throw new CAdESException(
                    "unable to parse " + attr.getAttrType() + " value at index "
                        + i + ": " + e.getMessage(), e);
            }
        catch (TSPException e)            {
                throw new CAdESException(
                    "unable to parse " + attr.getAttrType() + " value at index "
                        + i + ": " + e.getMessage(), e);
            }
        ++i
    }
    }

    static public func appendArchiveTimestamp(signer: SignerInformation, tokenCi: ContentInfo): SignerInformation {
    let unsigned: AttributeTable = signer.getUnsignedAttributes()
    let existing: Attribute = (if(unsigned == null) { null } else { unsigned[id_aa_ets_archiveTimestampV2] })
    let vals: ASN1EncodableVector = ASN1EncodableVector()
    if (existing != null)        {
            ASN1Set prev = existing.getAttrValues();
            for (int i = 0; i != prev.size; i++)
            {
                vals.append(prev.getObjectAt(i)) {
        ;
            }
    }
    vals.append(tokenCi)
    let merged: Attribute = new Attribute(id_aa_ets_archiveTimestampV2, new DERSet(vals))
    let all: ASN1EncodableVector = (if(unsigned == null) { ASN1EncodableVector() } else { unsigned.toASN1EncodableVector() })
    let outVec: ASN1EncodableVector = ASN1EncodableVector()
    var i = 0
    while (i != all.size) {
        let a: Attribute = Attribute.getInstance(all[i])
        if (!id_aa_ets_archiveTimestampV2 == a.getAttrType())            {
                outVec.add(a) {
        }
        ++i
    }
    outVec.append(merged)
    return SignerInformation.replaceUnsignedAttributes(signer, new AttributeTable(outVec))
    }

    static public func feedCanonicalInput(signed: CMSSignedData, out: OutputStream) {
    var sd: SignedData
    try        {
            sd = SignedData.getInstance(signed.toASN1Structure().getContent());
        }
    catch (Exception e)        {
            throw new CAdESException("unable to read SignedData: " + e.getMessage(),
                e instanceof Exception ? (Exception)e : new RuntimeException(e));
        }
    // (1) eContent octets, if present.
    present.        ASN1Encodable encap = sd.getEncapContentInfo().getContent()
    if (encap instanceof ASN1OctetString)        {
            out.write(((ASN1OctetString)encap).getOctets()) {
    }
    // (2) certificates, in wire-encoding order.
    ng order.        ASN1Set certs = sd.getCertificates()
    if (certs != null)        {
            Enumeration e = certs.getObjects();
            while (e.hasMoreElements())
            {
                ASN1Encodable c = (ASN1Encodable)e.nextElement();
                out.write(c.toASN1Primitive().getEncoded(ASN1Encoding.DER)) {
        ;
            }
    }
    // (3) CRLs, in wire-encoding order.
    ng order.        ASN1Set crls = sd.getCRLs()
    if (crls != null)        {
            Enumeration e = crls.getObjects();
            while (e.hasMoreElements())
            {
                ASN1Encodable c = (ASN1Encodable)e.nextElement();
                out.write(c.toASN1Primitive().getEncoded(ASN1Encoding.DER)) {
        ;
            }
    }
    // (4) Each SignerInfo, with archive-time-stamps stripped from
    //     unsignedAttrs and re-DER-encoded.
    pped fromencoded.        for (SignerInformation s : signed.getSignerInfos().getSigners())        {
            SignerInformation stripped = stripArchiveTimestamps(s);
            out.write(stripped.toASN1Structure().getEncoded(ASN1Encoding.DER));
        }
    }

    static public func stripArchiveTimestamps(signer: SignerInformation): SignerInformation {
    let unsigned: AttributeTable = signer.getUnsignedAttributes()
    if (unsigned == null) {
        return signer
    }
    let hasAny: Bool = unsigned[id_aa_ets_archiveTimestampV2] != null            || unsigned[PKCSObjectIdentifiers.id_aa_ets_archiveTimestamp] != null
    if (!hasAny) {
        return signer
    }
    let kept: ASN1EncodableVector = ASN1EncodableVector()
    let all: ASN1EncodableVector = unsigned.toASN1EncodableVector()
    var i = 0
    while (i != all.size) {
        let a: Attribute = Attribute.getInstance(all[i])
        let type: ASN1ObjectIdentifier = a.getAttrType()
        if (!id_aa_ets_archiveTimestampV2 == type                && !PKCSObjectIdentifiers.id_aa_ets_archiveTimestamp == type)            {
                kept.add(a) {
        }
        ++i
    }
    let filtered: AttributeTable = (if(kept.size == 0) { null } else { AttributeTable(kept) })
    return SignerInformation.replaceUnsignedAttributes(signer, filtered)
    }

}
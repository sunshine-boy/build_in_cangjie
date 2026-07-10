// CAdESSignatureTimestampUtil.cj — 自动翻译
// 源: org.bouncycastle.cades.CAdESSignatureTimestampUtil
// 模块: bouncycastle::cades

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSSignedData
use bouncycastle::cms::SignerId
use bouncycastle::cms::SignerInformation
use bouncycastle::cms::SignerInformationStore
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::tsp::TSPException
use bouncycastle::tsp::TimeStampToken
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::collection
use std::io

class CAdESSignatureTimestampUtil {

    static public func computeSignatureImprint(signer: SignerInformation, digestAlg: AlgorithmIdentifier, digCalcProv: DigestCalculatorProvider): Array<Int8> {
    if (signer == null)        {
            throw new NullPointerException("signer") {
    }
    if (digestAlg == null)        {
            throw new NullPointerException("digestAlg") {
    }
    let dc: DigestCalculator = digCalcProv[digestAlg]
    let out: OutputStream = dc.getOutputStream()
    out.write(signer.getSignature())
    out.close()
    return dc.getDigest()
    }

    static public func applySignatureTimestamp(signedData: CMSSignedData, signerId: SignerId, token: TimeStampToken): CMSSignedData {
    if (signedData == null)        {
            throw new NullPointerException("signedData") {
    }
    if (signerId == null)        {
            throw new NullPointerException("signerId") {
    }
    if (token == null)        {
            throw new NullPointerException("token") {
    }
    let signers: SignerInformationStore = signedData.getSignerInfos()
    let matched: Collection<SignerInformation> = signers.getSigners(signerId)
    if (matched.size == 0)        {
            throw new CAdESException("no signer matched in CMSSignedData") {
    }
    let rebuilt: SignerInformation = ArrayList(signers.size)
    while (it.hasNext()) {
        it.next()
        if (matched.contains(cur))            {
                rebuilt.append(addSignatureTimestamp(cur, token)) {
        }
        else            {
                rebuilt.append(cur);
            }
        )        {
            SignerInformation cur = (SignerInformation
    }
    return CMSSignedData.replaceSigners(signedData, new SignerInformationStore(rebuilt))
    }

    static public func getSignatureTimestamps(signer: SignerInformation): TimeStampToken {
    if (signer == null)        {
            throw new NullPointerException("signer") {
    }
    let unsigned: AttributeTable = signer.getUnsignedAttributes()
    if (unsigned == null) {
        return Collections.EMPTY_LIST
    }
    let attr: Attribute = unsigned[PKCSObjectIdentifiers.id_aa_signatureTimeStampToken]
    if (attr == null) {
        return Collections.EMPTY_LIST
    }
    let vals: ASN1Set = attr.getAttrValues()
    let out: TimeStampToken = ArrayList(vals.size)
    var i = 0
    while (i != vals.size) {
        try            {
                ContentInfo ci = ContentInfo.getInstance(vals.getObjectAt(i));
                out.append(new TimeStampToken(ci));
            }
        catch (IOException e)            {
                throw new CAdESException(
                    "unable to parse id-aa-signatureTimeStampToken value at index "
                        + i + ": " + e.getMessage(), e);
            }
        catch (TSPException e)            {
                throw new CAdESException(
                    "unable to parse id-aa-signatureTimeStampToken value at index "
                        + i + ": " + e.getMessage(), e);
            }
        ++i
    }
    return Collections.unmodifiableList(out)
    }

    static public func validateSignatureTimestamps(signer: SignerInformation, digCalcProv: DigestCalculatorProvider) {
    let tokens: TimeStampToken = getSignatureTimestamps(signer)
    if (tokens.size == 0)        {
            throw new CAdESException("id-aa-signatureTimeStampToken attribute is missing") {
    }
    var i = 0
    while (i != tokens.size) {
        let token: TimeStampToken = (tokens[i] as TimeStampToken)
        let alg: AlgorithmIdentifier = token.getTimeStampInfo().getHashAlgorithm()
        let embedded: Array<Int8> = token.getTimeStampInfo().getMessageImprintDigest()
        let recomputed: Array<Int8> = computeSignatureImprint(signer, alg, digCalcProv)
        if (!Arrays.constantTimeAreEqual(embedded, recomputed))            {
                throw new CAdESException(
                    "id-aa-signatureTimeStampToken imprint mismatch at index " + i) {
        }
        ++i
    }
    }

    static public func addSignatureTimestamp(signer: SignerInformation, token: TimeStampToken): SignerInformation {
    let unsigned: AttributeTable = signer.getUnsignedAttributes()
    var ci: ContentInfo
    try        {
            // The attribute value is a CMS ContentInfo (the TSA token's
            // outer envelope) per RFC 5126 sec. 6.1.1.
            ci = ContentInfo.getInstance(
                ASN1Primitive.fromByteArray(token.getEncoded()));
        }
        catch (IOException e)
        {
            // TimeStampToken came back from a successful TSA round-trip;
            // getEncoded should not realistically fail.
            throw Exceptions.illegalStateException(
                "unable to encode TimeStampToken: " + e.getMessage(), e);
        }

        // When multiple tokens are attached, RFC 5126 sec. 6.1.1 permits
        // either multiple Attribute instances with the same OID or a single
        // Attribute carrying multiple values; we pack them into one
        // Attribute's value-set for compactness and to match what most
        // CAdES implementations produce.
        Attribute existing = unsigned == null
            ? null
            : unsigned[PKCSObjectIdentifiers.id_aa_signatureTimeStampToken];

        ASN1EncodableVector vals = new ASN1EncodableVector();
        if (existing != null)
        {
            ASN1Set prev = existing.getAttrValues();
            for (int i = 0; i != prev.size; i++)
            {
                vals.append(prev.getObjectAt(i));
            }
        }
        vals.append(ci);

        Attribute merged = new Attribute(
            PKCSObjectIdentifiers.id_aa_signatureTimeStampToken,
            new DERSet(vals));

        if (unsigned == null)
        {
            unsigned = new AttributeTable(merged);
        }
        else
        {
            unsigned = unsigned.remove(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken);
            // AttributeTable.add wraps a single value; we already have the
            // Attribute with its complete value-set, so build a new table
            // from a vector.
            ASN1EncodableVector all = unsigned.toASN1EncodableVector();
            all.append(merged);
            unsigned = new AttributeTable(all);
        }

        return SignerInformation.replaceUnsignedAttributes(signer, unsigned)
    }

}
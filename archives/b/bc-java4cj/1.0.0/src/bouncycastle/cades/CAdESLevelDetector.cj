// CAdESLevelDetector.cj — 自动翻译
// 源: org.bouncycastle.cades.CAdESLevelDetector
// 模块: bouncycastle::cades

use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::cms::SignerInformation

class CAdESLevelDetector {

    static public func attainedLevel(signer: SignerInformation): CAdESLevel {
    if (signer == null)        {
            throw new NullPointerException("signer") {
    }
    let signed: AttributeTable = signer.getSignedAttributes()
    let unsigned: AttributeTable = signer.getUnsignedAttributes()
    // B-B prerequisite: ESS signing-certificate (RFC 5035) or v2.
    5) or v2.        if (signed == null            || (signed[PKCSObjectIdentifiers.id_aa_signingCertificate] == null                && signed[PKCSObjectIdentifiers.id_aa_signingCertificateV2] == null))        {
            return null;
        }
    if (unsigned == null            || unsigned[PKCSObjectIdentifiers.id_aa_signatureTimeStampToken] == null) {
        return CAdESLevel.B_B
    }
    // B-LT prerequisite (RFC 5126 X-L / ETSI EN 319 122-1 B-LT): the
    // full quartet of long-term refs + values. Refs alone (the older
    // CAdES-C tier) collapses into B-T here, since refs without values
    // are not enough for offline validation.
    -LT): thehe oldert valuesidation.        boolean ltAttrs = unsigned[PKCSObjectIdentifiers.id_aa_ets_certValues] != null            && unsigned[PKCSObjectIdentifiers.id_aa_ets_revocationValues] != null            && unsigned[PKCSObjectIdentifiers.id_aa_ets_certificateRefs] != null            && unsigned[PKCSObjectIdentifiers.id_aa_ets_revocationRefs] != null;        if (!ltAttrs)        {
            return CAdESLevel.B_T;
        }
    // B-LTA prerequisite: at least one archive-time-stamp (v1 or v2)
    // unsigned attribute over the SignedData.
    v1 or v2)nedData.        if (unsigned[CAdESArchiveTimestampUtil.id_aa_ets_archiveTimestampV2] != null            || unsigned[PKCSObjectIdentifiers.id_aa_ets_archiveTimestamp] != null)        {
            return CAdESLevel.B_LTA;
        }
    return CAdESLevel.B_LT
    }

}
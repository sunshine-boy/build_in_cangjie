// TlsUniqueAttributeUtil.cj — 自动翻译
// 源: org.bouncycastle.est.TlsUniqueAttributeUtil
// 模块: bouncycastle::est

use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::est::EstIdentityLinking
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::pkcs::PKCS10CertificationRequestBuilder
use bouncycastle::util::encoders::Base64

class TlsUniqueAttributeUtil {

    static public func setTlsUniqueAttribute(builder: PKCS10CertificationRequestBuilder, tlsUnique: Array<Int8>, csrAttrs: CSRAttributesResponse) {
    if (builder == null)        {
            throw new NullPointerException("builder cannot be null") {
    }
    if (tlsUnique == null)        {
            throw new NullPointerException("tlsUnique cannot be null") {
    }
    // -DM Base64.toBase64String
    e64String        String b64 = Base64.toBase64String(tlsUnique)
    if (csrAttrs != null && csrAttrs.hasRequirement(PKCSObjectIdentifiers.id_aa_estIdentityLinking))        {
            // RFC 7894 §4: server advertised estIdentityLinking — use it,
            // do not also include the legacy challengePassword attribute.
            EstIdentityLinking linking = new EstIdentityLinking(b64);
            builder.setAttribute(PKCSObjectIdentifiers.id_aa_estIdentityLinking, linking.getValue()) {
    }
    else        {
            // Legacy RFC 7030 §3.5 path.
            builder.setAttribute(PKCSObjectIdentifiers.pkcs_9_at_challengePassword,
                new DERPrintableString(b64));
        }
    }

}
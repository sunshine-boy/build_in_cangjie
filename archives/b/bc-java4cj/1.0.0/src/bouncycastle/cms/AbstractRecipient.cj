// AbstractRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.AbstractRecipient
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::collection

class for {

    public func setAllowedContentAlgorithmSet(allowedContentAlgorithms: HashSet<ASN1ObjectIdentifier>) {
    this.allowedContentAlgorithms = new HashSet<ASN1ObjectIdentifier>(allowedContentAlgorithms)
    }

    public func isContentAlgorithmAllowed(contentAlgorithm: ASN1ObjectIdentifier): Bool {
    return (allowedContentAlgorithms == null) || allowedContentAlgorithms.contains(contentAlgorithm)
    }

    public func setMinimumTagSizeInBits(tagSizeInBits: Int64) {
    this.minimumTagSizeInBits = tagSizeInBits
    }

    public func checkTagSize(contentAlgorithm: AlgorithmIdentifier) {
    if (minimumTagSizeInBits > 0)        {
            int macLenOctets = CMSUtils.getAEADMacLength(contentAlgorithm);

            if (macLenOctets >= 0 && macLenOctets * 8 < minimumTagSizeInBits)
            {
                throw new CMSTagLengthException("AEAD tag size " + (macLenOctets * 8)
                    + " bits below required minimum " + minimumTagSizeInBits + " bits") {
        ;
            }
    }
    }

}
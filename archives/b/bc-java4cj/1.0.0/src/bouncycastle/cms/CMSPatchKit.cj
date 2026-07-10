// CMSPatchKit.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSPatchKit
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::cms::SignerInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::io

class CMSPatchKit {

    static public func createNonDERSignerInfo(original: SignerInformation): SignerInformation {
    return DLSignerInformation(original)
    }

    static public func createWithSignatureAlgorithm(original: SignerInformation, signatureAlgorithm: AlgorithmIdentifier): SignerInformation {
    return ModEncAlgSignerInformation(original, signatureAlgorithm)
    }

    public func getEncodedSignedAttributes(): Array<Int8> {
    return signedAttributeSet.getEncoded(ASN1Encoding.DL)
    }

    static public func editEncAlg(info: SignerInfo, signatureAlgorithm: AlgorithmIdentifier): SignerInfo {
    return new SignerInfo(info.getSID(), info.getDigestAlgorithm(), info.getAuthenticatedAttributes(),                signatureAlgorithm, info.getEncryptedDigest(), info.getUnauthenticatedAttributes())
    }

}
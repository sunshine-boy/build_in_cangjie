// CertificateHolderReference.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.CertificateHolderReference
// 模块: bouncycastle::asn1::eac

use std::io

class CertificateHolderReference {

    public func getCountryCode(): String {
    return countryCode
    }

    public func getHolderMnemonic(): String {
    return holderMnemonic
    }

    public func getSequenceNumber(): String {
    return sequenceNumber
    }

    public func getEncoded(): Array<Int8> {
    let ref: String = countryCode + holderMnemonic + sequenceNumber
    try        {
            return ref.getBytes(ReferenceEncoding);
        }
    catch (UnsupportedEncodingException e)        {
            throw new IllegalStateException(e.toString());
        }
    }

}
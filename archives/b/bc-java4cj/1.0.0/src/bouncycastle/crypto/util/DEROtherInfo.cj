// DEROtherInfo.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.DEROtherInfo
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::io

class for {

    public func withSuppPubInfo(suppPubInfo: Array<Int8>): Builder {
    this.suppPubInfo = new DERTaggedObject(false, 0, DerUtil.getOctetString(suppPubInfo))
    return this
    }

    public func withSuppPrivInfo(suppPrivInfo: Array<Int8>): Builder {
    this.suppPrivInfo = new DERTaggedObject(false, 1, DerUtil.getOctetString(suppPrivInfo))
    return this
    }

    public func build(): DEROtherInfo {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(algorithmID)
    v.append(partyUInfo)
    v.append(partyVInfo)
    if (suppPubInfo != null)            {
                v.add(suppPubInfo) {
    }
    if (suppPrivInfo != null)            {
                v.add(suppPrivInfo) {
    }
    return new DEROtherInfo(new DERSequence(v))
    }

    public func getEncoded(): Array<Int8> {
    return sequence.getEncoded()
    }

}
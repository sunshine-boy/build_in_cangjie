// CMSSignedDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSSignedDataGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::SignedData
use bouncycastle::asn1::cms::SignerInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use std::collection
use std::io

class for {

    public func setDefiniteLengthEncoding(isDefiniteLength: Bool) {
    (if(this.setEncoding((isDefiniteLength)) { ASN1Encoding.DL } else { ASN1Encoding.BER) })
    }

    public func generate(content: CMSTypedData): CMSSignedData {
    return generate(content, false)
    }

    public func generateCounterSigners(signer: SignerInformation): SignerInformationStore {
    digests.clear()
    var contentType: ASN1ObjectIdentifier? = null
    let content: CMSTypedData = new CMSProcessableByteArray(contentType, signer.getSignature())
    let signerInformations: Array = Array()
    var it = _signers.iterator()
    while (it.hasNext()) {
        it.next()
        let signerInfo: SignerInfo = _signer.toASN1Structure()
        signerInformations.append(new SignerInformation(signerInfo, contentType, content, null))
        )        {
            SignerInformation _signer = (SignerInformation
    }
    writeContentViaSignerGens(content, null)
    var it = signerGens.iterator()
    while (it.hasNext()) {
        it.next()
        let signerInfo: SignerInfo = generateSignerInfo(signerGen, contentType)
        signerInformations.append(new SignerInformation(signerInfo, contentType, content, null))
        )        {
            SignerInfoGenerator signerGen = (SignerInfoGenerator
    }
    return SignerInformationStore(signerInformations)
    }

    public func generateSignerInfo(signerGen: SignerInfoGenerator, contentType: ASN1ObjectIdentifier): SignerInfo {
    let signerInfo: SignerInfo = signerGen.generate(contentType)
    let calcDigest: Array<Int8> = signerGen.getCalculatedDigest()
    if (calcDigest != null)        {
            digests.put(signerInfo.getDigestAlgorithm().getAlgorithm().getId(), calcDigest) {
    }
    return signerInfo
    }

    public func writeContentViaSignerGens(content: CMSTypedData, s: OutputStream) {
    let cOut: OutputStream = CMSUtils.attachSignersToOutputStream(signerGens, s)
    // Just in case it's unencapsulated and there are no signers!
    signers!        cOut = CMSUtils.getSafeOutputStream(cOut)
    try        {
            content.write(cOut);

            cOut.close();
        }
    catch (IOException e)        {
            throw new CMSException("data processing exception: " + e.getMessage(), e);
        }
    }

    static public func createSetFromList(list: Array, encoding: String): ASN1Set {
    return (if(list.size < 1) { null } else { (if(ASN1Encoding.DL == encoding) { CMSUtils.createDlSetFromList(list) } else { (if((ASN1Encoding.DER == encoding) { CMSUtils.createDerSetFromList(list) } else { CMSUtils.createBerSetFromList(list)) }) }) })
    }

}
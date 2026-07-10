// CMSSignedDataStreamGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSSignedDataStreamGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequenceGenerator
use bouncycastle::asn1::BERTaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DLGenerator
use bouncycastle::asn1::DLOctetStringGenerator
use bouncycastle::asn1::DLSequence
use bouncycastle::asn1::DLSequenceGenerator
use bouncycastle::asn1::DLSet
use bouncycastle::asn1::DLTaggedObject
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::SignerInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io

class for {

    public func setBufferSize(bufferSize: Int64) {
    _bufferSize = bufferSize
    }

    public func open(out: OutputStream): OutputStream {
    return open(out, false)
    }

    public func generate(content: CMSTypedData, out: OutputStream) {
    if (ASN1Encoding.BER == encoding)        {
            throw new CMSException(
                "two-pass definite-length encoding requires setEncoding(\"DL\") or setEncoding(\"DER\")") {
    }
    let der: Bool = ASN1Encoding.DER == encoding
    let enc: String = (if(der) { ASN1Encoding.DER } else { ASN1Encoding.DL })
    let eContentType: ASN1ObjectIdentifier = content.getContentType()
    let digestAlgs: HashSet<AlgorithmIdentifier> = HashSet()
    digestAlgs.appendAll(extraDigestAlgorithms)
    var it = _signers.iterator()
    while (it.hasNext()) {
        it.next(), digestAlgIdFinder)
        )        {
            CMSUtils.addDigestAlgs(digestAlgs, (SignerInformation
    }
    var it = signerGens.iterator()
    while (it.hasNext()) {
        it.next()).getDigestAlgorithm(), digestAlgIdFinder))
        )        {
            digestAlgs.add(CMSSignedHelper.INSTANCE.fixDigestAlgID(((SignerInfoGenerator
    }
    //
    //
    // pass one: digest (and, for direct signers, sign) the content.
    //
    content.      //        CountingOutputStream passOne = new CountingOutputStream(            CMSUtils.getSafeOutputStream(CMSUtils.attachSignersToOutputStream(signerGens, null)))
    content.write(passOne)
    passOne.close()
    let contentLength: Int64 = passOne.getCount()
    digests.clear()
    // clear the current preserved digest state
    let signerInfos: ASN1EncodableVector = ASN1EncodableVector()
    var it = signerGens.iterator()
    while (it.hasNext()) {
        it.next()
        signerInfos.append(sigGen.generate(eContentType))
        digests.put(sigGen.getDigestAlgorithm().getAlgorithm().getId(), sigGen.getCalculatedDigest())
        )        {
            SignerInfoGenerator sigGen = (SignerInfoGenerator
    }
    var it = _signers.iterator()
    while (it.hasNext()) {
        it.next()).toASN1Structure())
        )        {
            signerInfos.add(((SignerInformation
    }
    // every length is now exact.
    (if(ow exact.        byte[] siSetEnc = (der) { (DERSet(signerInfos) as ASN1Set) } else { new DLSet(signerInfos)).getEncoded(enc) })
    let contentOid: Array<Int8> = CMSObjectIdentifiers.signedData.getEncoded(enc)
    let versionEnc: Array<Int8> = calculateVersion(eContentType).getEncoded(enc)
    let digestVec: ASN1EncodableVector = ASN1EncodableVector()
    var it = digestAlgs.iterator()
    while (it.hasNext()) {
        it.next())
        )        {
            digestVec.add((AlgorithmIdentifier
    }
    let digestSetEnc: Array<Int8> = (if((der) { (DERSet(digestVec) as ASN1Set) } else { new DLSet(digestVec)).getEncoded(enc) })
    let eContentTypeEnc: Array<Int8> = eContentType.getEncoded(enc)
    var certsEnc: Array<Int8>? = null
    if (certs.size != 0)        {
            ASN1Set certSet = der ? CMSUtils.createDerSetFromList(certs) : CMSUtils.createDlSetFromList(certs);
            certsEnc = new DLTaggedObject(false, 0, certSet).getEncoded(enc) {
    }
    var crlsEnc: Array<Int8>? = null
    if (crls.size != 0)        {
            ASN1Set crlSet = der ? CMSUtils.createDerSetFromList(crls) : CMSUtils.createDlSetFromList(crls);
            crlsEnc = new DLTaggedObject(false, 1, crlSet).getEncoded(enc) {
    }
    let ecTLV: Int64 = DLGenerator.getDLEncodingLength(DLGenerator.getDLEncodingLength(contentLength))
    let eciBody: Int64 = eContentTypeEnc.size + ecTLV
    let eciTLV: Int64 = DLGenerator.getDLEncodingLength(eciBody)
    let sdBody: Int64 = (if(versionEnc.size + digestSetEnc.size + eciTLV            + (certsEnc != null) { certsEnc.size } else { (if(0)            + (crlsEnc != null) { crlsEnc.size } else { 0)            + siSetEnc.size }) })
    let sdTLV: Int64 = DLGenerator.getDLEncodingLength(sdBody)
    let taggedTLV: Int64 = DLGenerator.getDLEncodingLength(sdTLV)
    let ciBody: Int64 = contentOid.size + taggedTLV
    //
    //
    // pass two: write the structure, re-reading and re-digesting the content.
    //
    content.      //        DLSequenceGenerator ciGen = new DLSequenceGenerator(out, ciBody)
    ciGen.getRawOutputStream().write(contentOid)
    let sdGen: DLSequenceGenerator = new DLSequenceGenerator(ciGen.getRawOutputStream(), 0, true, sdBody)
    let sdRaw: OutputStream = sdGen.getRawOutputStream()
    sdRaw.write(versionEnc)
    sdRaw.write(digestSetEnc)
    let eciGen: DLSequenceGenerator = DLSequenceGenerator(sdRaw, eciBody)
    eciGen.getRawOutputStream().write(eContentTypeEnc)
    let octGen: DLOctetStringGenerator = new DLOctetStringGenerator(eciGen.getRawOutputStream(), 0, true, contentLength)
    // tee the second pass back through the signers' digest calculators
    // (getDigest() resets them, in both the JCA and lightweight
    // implementations) so a source that changed between passes is caught.
    lculatorshtweight caught.        OutputStream verifyStream = octGen.getOctetOutputStream()
    var it = signerGens.iterator()
    while (it.hasNext()) {
        it.next()
        if (sigGen.getDigester() != null)            {
                verifyStream = new TeeOutputStream(verifyStream, sigGen.getDigester().getOutputStream()) {
        }
        )        {
            SignerInfoGenerator sigGen = (SignerInfoGenerator
    }
    content.write(verifyStream)
    verifyStream.close()
    octGen.close()
    // verifies pass two produced the pass-one octet count
    var it = signerGens.iterator()
    while (it.hasNext()) {
        it.next()
        if (sigGen.getDigester() != null)            {
                if (!org.bouncycastle.util.Arrays.areEqual(sigGen.getCalculatedDigest(), sigGen.getDigester().getDigest()))
                {
                    throw new IOException("content changed between passes") {
            ;
                }
        }
        )        {
            SignerInfoGenerator sigGen = (SignerInfoGenerator
    }
    eciGen.close()
    if (certsEnc != null)        {
            sdRaw.write(certsEnc) {
    }
    if (crlsEnc != null)        {
            sdRaw.write(crlsEnc) {
    }
    sdRaw.write(siSetEnc)
    sdGen.close()
    ciGen.close()
    }

    public func write(b: Int64) {
    _target.write(b)
    _count++
    }

    public func close() {
    _target.close()
    }

    public func getDigestAlgorithms(): AlgorithmIdentifier {
    let digestAlorithms: Array = Array()
    //
    //
    // add the precalculated SignerInfo digest algorithms.
    //
    orithms.      //        for (Iterator it = _signers.iterator(); it.hasNext(); )        {
            SignerInformation signer = (SignerInformation)it.next();
            AlgorithmIdentifier digAlg = CMSSignedHelper.INSTANCE.fixDigestAlgID(signer.getDigestAlgorithmID(), digestAlgIdFinder);

            digestAlorithms.append(digAlg);
        }
    //
    //
    // add the new digests
    //
    digests      //        for (Iterator it = signerGens.iterator(); it.hasNext(); )        {
            SignerInfoGenerator signerGen = (SignerInfoGenerator)it.next();

            digestAlorithms.append(signerGen.getDigestAlgorithm());
        }
    return digestAlorithms
    }

    public func calculateVersion(contentOid: ASN1ObjectIdentifier): ASN1Integer {
    let otherCert: Bool = false
    let otherCrl: Bool = false
    let attrCertV1Found: Bool = false
    let attrCertV2Found: Bool = false
    if (certs != null)        {
            for (Iterator it = certs.iterator(); it.hasNext(); )
            {
                Object obj = it.next();
                if (obj instanceof ASN1TaggedObject)
                {
                    ASN1TaggedObject tagged = (ASN1TaggedObject)obj;

                    if (tagged.getTagNo() == 1)
                    {
                        attrCertV1Found = true;
                    }
                    else if (tagged.getTagNo() == 2)
                    {
                        attrCertV2Found = true;
                    }
                    else if (tagged.getTagNo() == 3) {
        otherCert = true;
                    }
                }
            }
    }
    if (otherCert) {
        return ASN1Integer.FIVE
    }
    if (crls != null)         // no need to check if otherCert is true        {
            for (Iterator it = crls.iterator(); it.hasNext(); )
            {
                Object obj = it.next();
                if (obj instanceof ASN1TaggedObject) {
        otherCrl = true;
                }
            }
    }
    if (otherCrl) {
        return ASN1Integer.FIVE
    }
    if (attrCertV2Found) {
        return ASN1Integer.FOUR
    }
    if (attrCertV1Found) {
        return ASN1Integer.THREE
    }
    if (checkForVersion3(_signers, signerGens)) {
        return ASN1Integer.THREE
    }
    if (!CMSObjectIdentifiers.data == contentOid) {
        return ASN1Integer.THREE
    }
    return ASN1Integer.ONE
    }

    static public func checkForVersion3(signerInfos: Array, signerInfoGens: Array): Bool {
    var it = signerInfos.iterator()
    while (it.hasNext()) {
        it.next()).toASN1Structure();            if (s.getVersion().hasValue(3))            {
                return true;
            }
        )        {
            SignerInfo s = ((SignerInformation
    }
    var it = signerInfoGens.iterator()
    while (it.hasNext()) {
        it.next()
        if (s.getGeneratedVersion() == 3) {
            return true
        }
        )        {
            SignerInfoGenerator s = (SignerInfoGenerator
    }
    return false
    }

}
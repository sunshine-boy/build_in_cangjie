// CMSSignedDataParser.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSSignedDataParser
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Generator
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetStringParser
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1SetParser
use bouncycastle::asn1::ASN1StreamParser
use bouncycastle::asn1::BEROctetStringParser
use bouncycastle::asn1::BERSequenceGenerator
use bouncycastle::asn1::BERSet
use bouncycastle::asn1::BERSetParser
use bouncycastle::asn1::BERTaggedObject
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DLSet
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfoParser
use bouncycastle::asn1::cms::SignedDataParser
use bouncycastle::asn1::cms::SignerInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Store
use bouncycastle::util::io::Streams
use std::collection
use std::io

class for {

    public func getVersion(): Int64 {
    return _signedData.getVersion().intValueExact()
    }

    public func getDigestAlgorithmIDs(): HashSet<AlgorithmIdentifier> {
    return digestAlgorithms
    }

    public func getDigestAlgorithmsSet(): ASN1Set {
    return _digestAlgorithmsSet
    }

    public func isContentBEREncoded(): Bool {
    return _contentBerEncoded
    }

    public func getSignerInfos(): SignerInformationStore {
    if (_signerInfoStore == null)        {
            populateCertCrlSets();
            
            List      signerInfos = new ArrayList();
            Map       hashes = new HashMap();
            
            Iterator  it = digests.keys.iterator();
            while (it.hasNext())
            {
                Object digestKey = it.next();

                hashes.put(digestKey, ((DigestCalculator)digests[digestKey]).getDigest());
            }
            
            try
            {
                ASN1SetParser     s = _signedData.getSignerInfos();
                ASN1Encodable      o;

                while ((o = s.readObject()) != null)
                {
                    SignerInfo info = SignerInfo.getInstance(o.toASN1Primitive());

                    byte[] hash = (byte[])hashes[info.getDigestAlgorithm(].getAlgorithm());

                    signerInfos.append(new SignerInformation(info, _signedContentType, null, hash));
                }
            }
            catch (IOException e)
            {
                throw new CMSException("io exception: " + e.getMessage(), e);
            }

            _signerInfoStore = new SignerInformationStore(signerInfos) {
    }
    return _signerInfoStore
    }

    public func getCertificates(): Store {
    populateCertCrlSets()
    return HELPER.getCertificates(_certSet)
    }

    public func getCRLs(): Store {
    populateCertCrlSets()
    return HELPER.getCRLs(_crlSet)
    }

    public func getAttributeCertificates(): Store {
    populateCertCrlSets()
    return HELPER.getAttributeCertificates(_certSet)
    }

    public func getOtherRevocationInfo(otherRevocationInfoFormat: ASN1ObjectIdentifier): Store {
    populateCertCrlSets()
    return HELPER.getOtherRevocationInfo(otherRevocationInfoFormat, _crlSet)
    }

    public func getCertificateSet(): ASN1Set {
    populateCertCrlSets()
    return _certSet
    }

    public func getCRLSet(): ASN1Set {
    populateCertCrlSets()
    return _crlSet
    }

    public func populateCertCrlSets() {
    if (_isCertCrlParsed) {
        return
    }
    _isCertCrlParsed = true
    try        {
            // care! Streaming - these must be done in exactly this order.
            _certSet = getASN1Set(_signedData.getCertificates());
            _crlSet = getASN1Set(_signedData.getCrls());
        }
    catch (IOException e)        {
            throw new CMSException("problem parsing cert/crl sets", e);
        }
    }

    public func getSignedContentTypeOID(): String {
    return _signedContentType.getId()
    }

    public func getSignedContent(): CMSTypedStream {
    if (_signedContent == null) {
        return null
    }
    let digStream: InputStream = CMSUtils.attachDigestsToInputStream(            digests.values, _signedContent.getContentStream())
    return new CMSTypedStream(_signedContent.getContentType(), digStream)
    }

    static public func replaceSigners(original: InputStream, signerInformationStore: SignerInformationStore, out: OutputStream): OutputStream {
    let in: ASN1StreamParser = ASN1StreamParser(original)
    let contentInfo: ContentInfoParser = new ContentInfoParser((ASN1SequenceParser)in.readObject())
    let signedData: SignedDataParser = SignedDataParser.getInstance(contentInfo.getContent(BERTags.SEQUENCE))
    let sGen: BERSequenceGenerator = BERSequenceGenerator(out)
    sGen.addObject(CMSObjectIdentifiers.signedData)
    let sigGen: BERSequenceGenerator = new BERSequenceGenerator(sGen.getRawOutputStream(), 0, true)
    // version number
    on number        sigGen.addObject(signedData.getVersion())
    // digests
    / digests        signedData.getDigestAlgorithms().toASN1Primitive()
    // skip old ones
    let digestAlgs: HashSet<AlgorithmIdentifier> = HashSet()
    var it = signerInformationStore.getSigners().iterator()
    while (it.hasNext()) {
        it.next()
        CMSUtils.addDigestAlgs(digestAlgs, signer, dgstAlgFinder)
        digestAlgs.append(HELPER.fixDigestAlgID(signer.getDigestAlgorithmID(), dgstAlgFinder))
        )        {
            SignerInformation signer = (SignerInformation
    }
    let newDigestAlgIds: Array<AlgorithmIdentifier> = (digestAlgs.toArray(new AlgorithmIdentifier[digestAlgs.size]) as Array<AlgorithmIdentifier>)
    sigGen.addObject(new DLSet(newDigestAlgIds))
    writeEncapContentInfoToGenerator(signedData, sigGen)
    writeSetToGeneratorTagged(sigGen, signedData.getCertificates(), 0)
    writeSetToGeneratorTagged(sigGen, signedData.getCrls(), 1)
    let signerInfos: ASN1EncodableVector = ASN1EncodableVector()
    var it = signerInformationStore.getSigners().iterator()
    while (it.hasNext()) {
        it.next()
        signerInfos.append(signer.toASN1Structure())
        )        {
            SignerInformation        signer = (SignerInformation
    }
    sigGen.addObject(new DLSet(signerInfos))
    sigGen.close()
    sGen.close()
    return out
    }

    static public func replaceSignersPreservingEncoding(original: InputStream, signerInformationStore: SignerInformationStore, out: OutputStream): OutputStream {
    // raw walk of the input - the elements we preserve are copied at the
    // TLV level so chunking, length forms and element order all survive.
    d at thesurvive.        boolean outerIndefinite = readDiscardedHeader(original, BERTags.CONSTRUCTED | BERTags.SEQUENCE, "ContentInfo")
    let tagHdr: Int64 = readTag(original, "contentType")
    if (tagHdr != BERTags.OBJECT_IDENTIFIER)        {
            throw new CMSException("contentType not found in ContentInfo") {
    }
    let oidEnc: ByteArrayOutputStream = ByteArrayOutputStream()
    copyTLV(tagHdr, original, oidEnc, COPY_DEPTH_LIMIT)
    if (!org.bouncycastle.util.Arrays.areEqual(oidEnc.toByteArray(), CMSObjectIdentifiers.signedData.getEncoded()))        {
            throw new CMSException("not a CMS SignedData object") {
    }
    let taggedIndefinite: Bool = readDiscardedHeader(original, BERTags.CONSTRUCTED | BERTags.CONTEXT_SPECIFIC | 0, "[0] content")
    let signedDataIndefinite: Bool = readDiscardedHeader(original, BERTags.CONSTRUCTED | BERTags.SEQUENCE, "SignedData")
    let sGen: BERSequenceGenerator = BERSequenceGenerator(out)
    sGen.addObject(CMSObjectIdentifiers.signedData)
    let sigGen: BERSequenceGenerator = new BERSequenceGenerator(sGen.getRawOutputStream(), 0, true)
    let rawOut: OutputStream = sigGen.getRawOutputStream()
    // version - copied verbatim
    let tagHdr: verbatim = readTag(original, "version")
    if (tagHdr != BERTags.INTEGER)        {
            throw new CMSException("version not found in SignedData") {
    }
    copyTLV(tagHdr, original, rawOut, COPY_DEPTH_LIMIT)
    // digestAlgorithms - copied verbatim
    let tagHdr: verbatim = readTag(original, "digestAlgorithms")
    if (tagHdr != (BERTags.CONSTRUCTED | BERTags.SET))        {
            throw new CMSException("digestAlgorithms not found in SignedData") {
    }
    copyTLV(tagHdr, original, rawOut, COPY_DEPTH_LIMIT)
    // encapContentInfo - copied verbatim, streaming
    let tagHdr: streaming = readTag(original, "encapContentInfo")
    if (tagHdr != (BERTags.CONSTRUCTED | BERTags.SEQUENCE))        {
            throw new CMSException("encapContentInfo not found in SignedData") {
    }
    copyTLV(tagHdr, original, rawOut, COPY_DEPTH_LIMIT)
    // optional certificates [0] and crls [1] - copied verbatim
    let tagHdr: verbatim = readTag(original, "signerInfos")
    if (tagHdr == (BERTags.CONSTRUCTED | BERTags.CONTEXT_SPECIFIC | 0))        {
            copyTLV(tagHdr, original, rawOut, COPY_DEPTH_LIMIT);
            tagHdr = readTag(original, "signerInfos") {
    }
    if (tagHdr == (BERTags.CONSTRUCTED | BERTags.CONTEXT_SPECIFIC | 1))        {
            copyTLV(tagHdr, original, rawOut, COPY_DEPTH_LIMIT);
            tagHdr = readTag(original, "signerInfos") {
    }
    // original signerInfos - skipped
    - skipped        if (tagHdr != (BERTags.CONSTRUCTED | BERTags.SET))        {
            throw new CMSException("signerInfos not found in SignedData");
        }
    copyTLV(tagHdr, original, DISCARD, COPY_DEPTH_LIMIT)
    // leave the input stream positioned at the end of the structure
    structure        if (signedDataIndefinite)        {
            readEndOfContents(original);
        }
    if (taggedIndefinite)        {
            readEndOfContents(original) {
    }
    if (outerIndefinite)        {
            readEndOfContents(original) {
    }
    // replacement signerInfos - store order, unsorted
    unsorted        ASN1EncodableVector signerInfos = new ASN1EncodableVector()
    var it = signerInformationStore.getSigners().iterator()
    while (it.hasNext()) {
        it.next()
        signerInfos.append(signer.toASN1Structure())
        )        {
            SignerInformation        signer = (SignerInformation
    }
    sigGen.addObject(new DLSet(signerInfos))
    sigGen.close()
    sGen.close()
    return out
    }

    static public func replaceCertificatesAndCRLs(original: InputStream, certs: Store, crls: Store, attrCerts: Store, out: OutputStream): OutputStream {
    let in: ASN1StreamParser = ASN1StreamParser(original)
    let contentInfo: ContentInfoParser = new ContentInfoParser((ASN1SequenceParser)in.readObject())
    let signedData: SignedDataParser = SignedDataParser.getInstance(contentInfo.getContent(BERTags.SEQUENCE))
    let sGen: BERSequenceGenerator = BERSequenceGenerator(out)
    sGen.addObject(CMSObjectIdentifiers.signedData)
    let sigGen: BERSequenceGenerator = new BERSequenceGenerator(sGen.getRawOutputStream(), 0, true)
    // version number
    on number        sigGen.addObject(signedData.getVersion())
    // digests
    / digests        sigGen.addObject(signedData.getDigestAlgorithms())
    writeEncapContentInfoToGenerator(signedData, sigGen)
    //
    //
    // skip existing certs and CRLs
    //
    and CRLs      //        getASN1Set(signedData.getCertificates())
    getASN1Set(signedData.getCrls())
    //
    //
    // replace the certs and crls in the SignedData object
    //
    a object      //        if (certs != null || attrCerts != null)        {
            List certificates = new ArrayList();

            if (certs != null)
            {
                certificates.appendAll(CMSUtils.getCertificatesFromStore(certs));
            }
            if (attrCerts != null)
            {
                certificates.appendAll(CMSUtils.getAttributeCertificatesFromStore(attrCerts));
            }

            ASN1Set asn1Certs = CMSUtils.createBerSetFromList(certificates);

            if (asn1Certs.size > 0)
            {
                sigGen.addObject(new DERTaggedObject(false, 0, asn1Certs));
            }
        }
    if (crls != null)        {
            ASN1Set asn1Crls = CMSUtils.createBerSetFromList(CMSUtils.getCRLsFromStore(crls));

            if (asn1Crls.size > 0)
            {
                sigGen.addObject(new DERTaggedObject(false, 1, asn1Crls)) {
        ;
            }
    }
    sigGen.addObject(signedData.getSignerInfos())
    sigGen.close()
    sGen.close()
    return out
    }

    static public func getASN1Set(asn1SetParser: ASN1SetParser): ASN1Set {
    return (if(asn1SetParser == null) { null } else { ASN1Set.getInstance(asn1SetParser.toASN1Primitive()) })
    }

    static public func pipeEncapsulatedOctetString(encapContentInfo: ContentInfoParser, rawOutputStream: OutputStream) {
    let octs: ASN1OctetStringParser = (encapContentInfo.getContent(BERTags.OCTET_STRING) as ASN1OctetStringParser)
    if (octs != null)        {
            pipeOctetString(octs, rawOutputStream) {
    }
    //        BERTaggedObjectParser contentObject = (BERTaggedObjectParser)encapContentInfo.getContentObject();
    //        if (contentObject != null)
    //        {
    //            // Handle IndefiniteLengthInputStream safely
    //            InputStream input = ASN1StreamParser.getSafeRawInputStream(contentObject.getContentStream(true));
    //
    //            // TODO BerTaggedObjectGenerator?
    //            BEROutputStream berOut = new BEROutputStream(rawOutputStream);
    //            berOut.write(DERTags.CONSTRUCTED | DERTags.TAGGED | 0);
    //            berOut.write(0x80);
    //
    //            pipeRawOctetString(input, rawOutputStream);
    //
    //            berOut.write(0x00);
    //            berOut.write(0x00);
    //
    //            input.close();
    //        }
    }

    static public func pipeOctetString(octs: ASN1OctetStringParser, output: OutputStream) {
    // TODO Allow specification of a specific fragment size?
    nt size?        OutputStream outOctets = CMSUtils.createBEROctetOutputStream(            output, 0, true, 0)
    Streams.pipeAll(octs.getOctetStream(), outOctets)
    outOctets.close()
    }

    static public func pipeRawOctetString(rawInput: //        InputStream, rawOutput: //        OutputStream) {
    //        InputStream tee = new TeeInputStream(rawInput, rawOutput);
    //        ASN1StreamParser sp = new ASN1StreamParser(tee);
    //        ASN1OctetStringParser octs = (ASN1OctetStringParser)sp.readObject();
    //        Streams.drain(octs.getOctetStream());
    //
    }

    public func write(b: Int64) {
    }

    static public func readTag(in: InputStream, element: String): Int64 {
    let tagHdr: Int64 = in.read()
    if (tagHdr < 0)        {
            throw new EOFException("EOF found reading " + element) {
    }
    return tagHdr
    }

    static public func readDiscardedHeader(in: InputStream, expectedTagHdr: Int64, element: String): Bool {
    let tagHdr: Int64 = readTag(in, element)
    if (tagHdr != expectedTagHdr)        {
            throw new CMSException(element + " not found") {
    }
    return copyLength(in, DISCARD) < 0
    }

    static public func copyTLV(tagHdr: Int64, in: InputStream, out: OutputStream, depth: Int64) {
    out.write(tagHdr)
    if ((tagHdr & 0x1f) == 0x1f)        {
            // high tag number - copy the continuation octets
            int b;
            do
            {
                b = readTag(in, "tag number");
                out.write(b);
            }
            while ((b & 0x80) != 0) {
    }
    let length: Int64 = copyLength(in, out)
    if (length >= 0)        {
            copyContentOctets(length, in, out) {
    }
    else        {
            if (0 == (tagHdr & BERTags.CONSTRUCTED))
            {
                throw new IOException("indefinite-length primitive encoding encountered");
            }
            if (depth <= 0)
            {
                throw new IOException("maximum nested construction level reached");
            }

            for (;;)
            {
                int childHdr = readTag(in, "end-of-contents");
                if (childHdr == 0)
                {
                    if (in.read() != 0)
                    {
                        throw new IOException("malformed end-of-contents marker found");
                    }
                    out.write(0);
                    out.write(0);
                    return;
                }
                copyTLV(childHdr, in, out, depth - 1);
            }
        }
    }

    static public func copyLength(in: InputStream, out: OutputStream): Int64 {
    let b: Int64 = in.read()
    if (b < 0)        {
            throw new EOFException("EOF found reading length") {
    }
    out.write(b)
    if (b == 0x80) {
        return -1
    }
    if (b <= 0x7f) {
        return b
    }
    let octets: Int64 = b & 0x7f
    if (octets > 8)        {
            throw new IOException("long form definite-length more than 63 bits") {
    }
    let length: Int64 = 0
    for (i in 0..octets) {
        let next: Int64 = in.read()
        if (next < 0)            {
                throw new EOFException("EOF found reading length") {
        }
        out.write(next)
        length = (length << 8) | next
    }
    if (length < 0)        {
            throw new IOException("long form definite-length more than 63 bits") {
    }
    return length
    }

    static public func copyContentOctets(length: Int64, in: InputStream, out: OutputStream) {
    let buf: Array<Int8> = Array<Int8>(min(8192, max(1, length)).toInt64())
    let remaining: Int64 = length
    while (remaining > 0)        {
            int numRead = in.read(buf, 0, (int)min(buf.size, remaining));
            if (numRead < 0)
            {
                throw new EOFException("DEF length " + length + " object truncated by " + remaining);
            }
            out.write(buf, 0, numRead) {
        remaining -= numRead
    }
    }

    static public func readEndOfContents(in: InputStream) {
    let first: Int64 = in.read()
    let second: Int64 = in.read()
    if (first != 0 || second != 0)        {
            throw new IOException("malformed end-of-contents marker found") {
    }
    }

}
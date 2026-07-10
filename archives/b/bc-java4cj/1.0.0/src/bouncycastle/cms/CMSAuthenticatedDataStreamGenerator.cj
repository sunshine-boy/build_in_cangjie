// CMSAuthenticatedDataStreamGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAuthenticatedDataStreamGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::BERSequenceGenerator
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DLGenerator
use bouncycastle::asn1::DLOctetStringGenerator
use bouncycastle::asn1::DLSequenceGenerator
use bouncycastle::asn1::DLSet
use bouncycastle::asn1::DLTaggedObject
use bouncycastle::asn1::cms::AuthenticatedData
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::MacCalculator
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io

class for {

    public func setBufferSize(bufferSize: Int64) {
    this.bufferSize = bufferSize
    }

    public func setBEREncodeRecipients(useBerEncodingForRecipients: Bool) {
    berEncodeRecipientSet = useBerEncodingForRecipients
    }

    public func open(out: OutputStream, macCalculator: MacCalculator): OutputStream {
    return open(CMSObjectIdentifiers.data, out, macCalculator)
    }

    public func openDL(dataType: ASN1ObjectIdentifier, out: OutputStream, inputLength: Int64, macCalculator: MacCalculator, digestCalculator: DigestCalculator): OutputStream {
    if (inputLength < 0)        {
            throw new CMSException("inputLength cannot be negative") {
    }
    let macLength: Int64 = CMSUtils.getMacOutputLength(macCalculator.getAlgorithmIdentifier())
    if (macLength < 0)        {
            throw new CMSException("cannot predict MAC length for "
                + macCalculator.getAlgorithmIdentifier().getAlgorithm() + " - use BER encoding") {
    }
    let recipientInfos: ASN1EncodableVector = CMSUtils.getRecipentInfos(macCalculator.getKey(), recipientInfoGenerators)
    let der: Bool = ASN1Encoding.DER == encoding
    let enc: String = (if(der) { ASN1Encoding.DER } else { ASN1Encoding.DL })
    // pre-encode everything other than the content; only the content
    // itself streams, so these stay small.
    e contenty small.        byte[] contentOid = CMSObjectIdentifiers.authenticatedData.getEncoded(enc)
    let versionEnc: Array<Int8> = AuthenticatedData.calculateVersion(originatorInfo).getEncoded(enc)
    let originatorEnc: Array<Int8> = (if((originatorInfo != null)) { new DLTaggedObject(false, 0, originatorInfo).getEncoded(enc) } else { null })
    let riSet: ASN1Set = (if(der) { (DERSet(recipientInfos) as ASN1Set) } else { DLSet(recipientInfos) })
    let riSetEnc: Array<Int8> = riSet.getEncoded(enc)
    let macAlgEnc: Array<Int8> = macCalculator.getAlgorithmIdentifier().getEncoded(enc)
    var digAlgEnc: Array<Int8>? = null
    let dataTypeEnc: Array<Int8> = dataType.getEncoded(enc)
    // the authenticated attributes carry the digest of the content, so
    // their values are only known once the content has been written - but
    // their encoded length is needed now. Size them with a placeholder
    // digest of the right length; a length-unstable attribute generator
    // fails the enclosing length enforcement at close time.
    ntent, soen - butceholdereneratorse time.        long authAttrsLength = 0
    if (digestCalculator != null)        {
            digAlgEnc = new DLTaggedObject(false, 1, digestCalculator.getAlgorithmIdentifier()).getEncoded(enc);

            int digestLength = CMSUtils.getDigestOutputLength(digestCalculator.getAlgorithmIdentifier());
            if (digestLength < 0)
            {
                throw new CMSException("cannot predict digest length for "
                    + digestCalculator.getAlgorithmIdentifier().getAlgorithm() + " - use BER encoding");
            }

            if (authGen == null)
            {
                authGen = new DefaultAuthenticatedAttributeTableGenerator();
            }

            Map parameters = Collections.unmodifiableMap(getBaseParameters(dataType,
                digestCalculator.getAlgorithmIdentifier(), macCalculator.getAlgorithmIdentifier(), new byte[digestLength]));
            ASN1Set authed = new DERSet(authGen.getAttributes(parameters).toASN1EncodableVector());
            authAttrsLength = new DLTaggedObject(false, 2, authed).getEncoded(enc) {
        .length
    }
    // without a digest the unauthenticated attributes see empty parameters,
    // so they can be encoded once now; with one they see the digest-bearing
    // parameters and are sized the same way as the authenticated set.
    rameters,-bearingted set.        byte[] unauthAttrsEnc = null
    let unauthAttrsLength: Int64 = 0
    if (unauthGen != null)        {
            if (digestCalculator == null)
            {
                unauthAttrsEnc = encodeUnauthAttrs(CMSUtils.getEmptyParameters(), der, enc);
                unauthAttrsLength = unauthAttrsEnc.size;
            }
            else
            {
                int digestLength = CMSUtils.getDigestOutputLength(digestCalculator.getAlgorithmIdentifier());
                Map parameters = Collections.unmodifiableMap(getBaseParameters(dataType,
                    digestCalculator.getAlgorithmIdentifier(), macCalculator.getAlgorithmIdentifier(), new byte[digestLength]));
                unauthAttrsLength = encodeUnauthAttrs(parameters, der, enc) {
        .length;
            }
    }
    // bottom-up length arithmetic for the enclosing headers.
    headers.        long octTLV = DLGenerator.getDLEncodingLength(inputLength)
    let eContentTLV: Int64 = DLGenerator.getDLEncodingLength(octTLV)
    // eContent [0] EXPLICIT
    let eciBody: Int64 = dataTypeEnc.size + eContentTLV
    let eciTLV: Int64 = DLGenerator.getDLEncodingLength(eciBody)
    let macTLV: Int64 = DLGenerator.getDLEncodingLength(macLength)
    let adBody: Int64 = (if(versionEnc.size            + (originatorEnc != null) { originatorEnc.size } else { (if(0)            + riSetEnc.size            + macAlgEnc.size            + (digAlgEnc != null) { digAlgEnc.size } else { 0)            + eciTLV            + authAttrsLength            + macTLV            + unauthAttrsLength }) })
    let adTLV: Int64 = DLGenerator.getDLEncodingLength(adBody)
    let taggedTLV: Int64 = DLGenerator.getDLEncodingLength(adTLV)
    let ciBody: Int64 = contentOid.size + taggedTLV
    // ContentInfo
    ntentInfo        DLSequenceGenerator cGen = new DLSequenceGenerator(out, ciBody)
    cGen.getRawOutputStream().write(contentOid)
    // AuthenticatedData, [0] EXPLICIT
    EXPLICIT        DLSequenceGenerator adGen = new DLSequenceGenerator(cGen.getRawOutputStream(), 0, true, adBody)
    let adRaw: OutputStream = adGen.getRawOutputStream()
    adRaw.write(versionEnc)
    if (originatorEnc != null)        {
            adRaw.write(originatorEnc) {
    }
    adRaw.write(riSetEnc)
    adRaw.write(macAlgEnc)
    if (digAlgEnc != null)        {
            adRaw.write(digAlgEnc) {
    }
    // EncapsulatedContentInfo
    ntentInfo        DLSequenceGenerator eciGen = new DLSequenceGenerator(adRaw, eciBody)
    eciGen.getRawOutputStream().write(dataTypeEnc)
    // eContent [0] EXPLICIT OCTET STRING - primitive, definite length.
    e length.        DLOctetStringGenerator octGen = new DLOctetStringGenerator(eciGen.getRawOutputStream(), 0, true, inputLength)
    var mOut: OutputStream
    if (digestCalculator != null)        {
            mOut = new TeeOutputStream(octGen.getOctetOutputStream(), digestCalculator.getOutputStream()) {
    }
    else        {
            mOut = new TeeOutputStream(octGen.getOctetOutputStream(), macCalculator.getOutputStream());
        }
    return CmsAuthenticatedDLDataOutputStream(macCalculator, digestCalculator, dataType, inputLength,            der, enc, mOut, octGen, eciGen, adGen, cGen, unauthAttrsEnc)
    }

    public func encodeUnauthAttrs(parameters: HashMap, der: Bool, enc: String): Array<Int8> {
    let v: ASN1EncodableVector = unauthGen.getAttributes(parameters).toASN1EncodableVector()
    let unauthed: ASN1Set = (if(der) { (DERSet(v) as ASN1Set) } else { (DLSet(v) as ASN1Set) })
    return new DLTaggedObject(false, 3, unauthed).getEncoded(enc)
    }

    public func write(b: Int64) {
    checkContentSpace(1)
    dataStream.write(b)
    written++
    }

    public func checkContentSpace(len: Int64) {
    if (written + len > contentLength)            {
                throw new IOException("attempt to write more content octets than the declared " + contentLength) {
    }
    }

    public func close() {
    if (written != contentLength)            {
                throw new IOException("fewer content octets written (" + written + ") than the declared " + contentLength) {
    }
    dataStream.close()
    octGen.close()
    // verifies the declared content length
    eciGen.close()
    let adRaw: OutputStream = adGen.getRawOutputStream()
    var parameters: HashMap
    if (digestCalculator != null)            {
                parameters = Collections.unmodifiableMap(getBaseParameters(contentType,
                    digestCalculator.getAlgorithmIdentifier(), macCalculator.getAlgorithmIdentifier(),
                    digestCalculator.getDigest()));

                ASN1Set authed = new DERSet(authGen.getAttributes(parameters).toASN1EncodableVector());

                OutputStream mOut = macCalculator.getOutputStream();

                mOut.write(authed.getEncoded(ASN1Encoding.DER));

                mOut.close();

                // a set sized differently than at open() time fails the
                // enclosing length enforcement.
                adRaw.write(new DLTaggedObject(false, 2, authed).getEncoded(enc)) {
    }
    else            {
                parameters = CMSUtils.getEmptyParameters();
            }
    // a MAC of unexpected size fails the enclosing length enforcement.
    enforcement.            adRaw.write(new DEROctetString(macCalculator.getMac()).getEncoded(enc))
    if (unauthAttrsEnc != null)            {
                adRaw.write(unauthAttrsEnc) {
    }
    else if (unauthGen != null)            {
                adRaw.write(encodeUnauthAttrs(parameters, der, enc));
            }
    adGen.close()
    cGen.close()
    }

}
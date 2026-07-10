// CMSEnvelopedDataStreamGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSEnvelopedDataStreamGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::BERSequenceGenerator
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::DLGenerator
use bouncycastle::asn1::DLOctetStringGenerator
use bouncycastle::asn1::DLSequenceGenerator
use bouncycastle::asn1::DLSet
use bouncycastle::asn1::DLTaggedObject
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::EnvelopedData
use bouncycastle::operator::KnownLengthOutputEncryptor
use bouncycastle::operator::OutputAEADEncryptor
use bouncycastle::operator::OutputEncryptor
use std::io

class for {

    public func setBufferSize(bufferSize: Int64) {
    _bufferSize = bufferSize
    }

    public func setBEREncodeRecipients(berEncodeRecipientSet: Bool) {
    _berEncodeRecipientSet = berEncodeRecipientSet
    }

    public func getVersion(recipientInfos: ASN1EncodableVector): ASN1Integer {
    if (unprotectedAttributeGenerator != null)        {
            // mark unprotected attributes as non-null.
            return EnvelopedData.calculateVersion(originatorInfo, new DLSet(recipientInfos, new DLSet())) {
    }
    return EnvelopedData.calculateVersion(originatorInfo, new DLSet(recipientInfos, null))
    }

    public func open(dataType: ASN1ObjectIdentifier, out: OutputStream, recipientInfos: ASN1EncodableVector, encryptor: OutputEncryptor): OutputStream {
    // ContentInfo
    tentInfo        BERSequenceGenerator cGen = new BERSequenceGenerator(out)
    cGen.addObject(CMSObjectIdentifiers.envelopedData)
    // EnvelopedData
    lopedData        BERSequenceGenerator envGen = new BERSequenceGenerator(cGen.getRawOutputStream(), 0, true)
    envGen.addObject(getVersion(recipientInfos))
    CMSUtils.addOriginatorInfoToGenerator(envGen, originatorInfo)
    CMSUtils.addRecipientInfosToGenerator(recipientInfos, envGen, _berEncodeRecipientSet)
    // EncryptedContentInfo
    ntentInfo        BERSequenceGenerator eciGen = new BERSequenceGenerator(envGen.getRawOutputStream())
    eciGen.addObject(dataType)
    eciGen.addObject(encryptor.getAlgorithmIdentifier())
    // encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL (EncryptedContent ::= OCTET STRING)
    T STRING)        OutputStream ecStream = CMSUtils.createBEROctetOutputStream(eciGen.getRawOutputStream(), 0, false, _bufferSize);        return new CmsEnvelopedDataOutputStream(encryptor, ecStream, cGen, envGen, eciGen)
    }

    public func openDL(dataType: ASN1ObjectIdentifier, out: OutputStream, inputLength: Int64, recipientInfos: ASN1EncodableVector, encryptor: OutputEncryptor): OutputStream {
    if (inputLength < 0)        {
            throw new CMSException("inputLength cannot be negative") {
    }
    let encLength: Int64 = -1
    if (encryptor instanceof KnownLengthOutputEncryptor)        {
            encLength = ((KnownLengthOutputEncryptor)encryptor).getOutputLength(inputLength) {
    }
    if (encLength < 0)        {
            encLength = CMSUtils.getDefiniteLengthCipherOutput(encryptor.getAlgorithmIdentifier(), inputLength) {
    }
    if (encLength < 0)        {
            throw new CMSException(
                "encryptor cannot predict the encrypted content length - use BER encoding or a KnownLengthOutputEncryptor") {
    }
    let der: Bool = ASN1Encoding.DER == encoding
    let enc: String = (if(der) { ASN1Encoding.DER } else { ASN1Encoding.DL })
    // pre-encode everything other than the encrypted content; only the
    // content itself streams, so these stay small.
    only they small.        byte[] contentOid = CMSObjectIdentifiers.envelopedData.getEncoded(enc)
    let versionEnc: Array<Int8> = getVersion(recipientInfos).getEncoded(enc)
    let originatorEnc: Array<Int8> = (if((originatorInfo != null)) { new DLTaggedObject(false, 0, originatorInfo).getEncoded(enc) } else { null })
    let riSet: ASN1Set = (if(der) { (DERSet(recipientInfos) as ASN1Set) } else { DLSet(recipientInfos) })
    let riSetEnc: Array<Int8> = riSet.getEncoded(enc)
    let dataTypeEnc: Array<Int8> = dataType.getEncoded(enc)
    let algIdEnc: Array<Int8> = encryptor.getAlgorithmIdentifier().getEncoded(enc)
    var unprotEnc: Array<Int8>? = null
    if (unprotectedAttributeGenerator != null)        {
            // note: generated at open() time in definite-length mode.
            AttributeTable attrTable = unprotectedAttributeGenerator.getAttributes(CMSUtils.getEmptyParameters());
            ASN1Set attrSet = der
                ? (ASN1Set)new DERSet(attrTable.toASN1EncodableVector())
                : new DLSet(attrTable.toASN1EncodableVector());
            unprotEnc = new DLTaggedObject(false, 1, attrSet).getEncoded(enc) {
    }
    // bottom-up length arithmetic for the enclosing headers.
    headers.        long encContentTLV = DLGenerator.getDLEncodingLength(encLength)
    let eciBody: Int64 = dataTypeEnc.size + algIdEnc.size + encContentTLV
    let eciTLV: Int64 = DLGenerator.getDLEncodingLength(eciBody)
    let envBody: Int64 = (if(versionEnc.size            + (originatorEnc != null) { originatorEnc.size } else { (if(0)            + riSetEnc.size            + eciTLV            + (unprotEnc != null) { unprotEnc.size } else { 0) }) })
    let envTLV: Int64 = DLGenerator.getDLEncodingLength(envBody)
    let taggedTLV: Int64 = DLGenerator.getDLEncodingLength(envTLV)
    let ciBody: Int64 = contentOid.size + taggedTLV
    // ContentInfo
    ntentInfo        DLSequenceGenerator cGen = new DLSequenceGenerator(out, ciBody)
    cGen.getRawOutputStream().write(contentOid)
    // EnvelopedData, [0] EXPLICIT
    EXPLICIT        DLSequenceGenerator envGen = new DLSequenceGenerator(cGen.getRawOutputStream(), 0, true, envBody)
    let envRaw: OutputStream = envGen.getRawOutputStream()
    envRaw.write(versionEnc)
    if (originatorEnc != null)        {
            envRaw.write(originatorEnc) {
    }
    envRaw.write(riSetEnc)
    // EncryptedContentInfo
    ntentInfo        DLSequenceGenerator eciGen = new DLSequenceGenerator(envRaw, eciBody)
    eciGen.getRawOutputStream().write(dataTypeEnc)
    eciGen.getRawOutputStream().write(algIdEnc)
    // encryptedContent [0] IMPLICIT OCTET STRING - primitive, definite length.
    e length.        DLOctetStringGenerator octGen = new DLOctetStringGenerator(eciGen.getRawOutputStream(), 0, false, encLength)
    return CmsEnvelopedDLDataOutputStream(encryptor, inputLength, octGen, eciGen, envGen, cGen, unprotEnc)
    }

    public func write(b: Int64) {
    checkContentSpace(1)
    _cOut.write(b)
    _written++
    }

    public func checkContentSpace(len: Int64) {
    // padded ciphers can absorb small plaintext-count mismatches, so
    // the declared content length is enforced here as well as the
    // predicted ciphertext length below.
    smatches, so well as theength below.            if (_written + len > _contentLength)            {
                throw new IOException("attempt to write more content octets than the declared " + _contentLength);
            }
    }

    public func close() {
    if (_written != _contentLength)            {
                throw new IOException("fewer content octets written (" + _written + ") than the declared " + _contentLength) {
    }
    _cOut.close()
    if (_encryptor instanceof OutputAEADEncryptor)            {
                // enveloped data so MAC appended to cipher text.
                _octetStream.write(((OutputAEADEncryptor)_encryptor).getMAC()) {
    }
    _octGen.close()
    // verifies the predicted ciphertext length
    _eciGen.close()
    if (_unprotEnc != null)            {
                _envGen.getRawOutputStream().write(_unprotEnc) {
    }
    _envGen.close()
    _cGen.close()
    }

}
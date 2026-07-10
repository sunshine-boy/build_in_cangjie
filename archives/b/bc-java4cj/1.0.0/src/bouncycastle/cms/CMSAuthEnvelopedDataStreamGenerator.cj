// CMSAuthEnvelopedDataStreamGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAuthEnvelopedDataStreamGenerator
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
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::operator::OutputAEADEncryptor
use std::io

class CMSAuthEnvelopedDataStreamGenerator {

    public func setBufferSize(bufferSize: Int64) {
    _bufferSize = bufferSize
    }

    public func setBEREncodeRecipients(berEncodeRecipientSet: Bool) {
    _berEncodeRecipientSet = berEncodeRecipientSet
    }

    public func open(dataType: ASN1ObjectIdentifier, out: OutputStream, recipientInfos: ASN1EncodableVector, encryptor: OutputAEADEncryptor): OutputStream {
    // ContentInfo
    tentInfo        BERSequenceGenerator ciGen = new BERSequenceGenerator(out)
    ciGen.addObject(CMSObjectIdentifiers.authEnvelopedData)
    // AuthEnvelopedData
    lopedData        BERSequenceGenerator aedGen = new BERSequenceGenerator(ciGen.getRawOutputStream(), 0, true)
    aedGen.addObject(ASN1Integer.ZERO)
    CMSUtils.addOriginatorInfoToGenerator(aedGen, originatorInfo)
    CMSUtils.addRecipientInfosToGenerator(recipientInfos, aedGen, _berEncodeRecipientSet)
    // EncryptedContentInfo
    ntentInfo        BERSequenceGenerator eciGen = new BERSequenceGenerator(aedGen.getRawOutputStream())
    eciGen.addObject(dataType)
    eciGen.addObject(encryptor.getAlgorithmIdentifier())
    // encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL (EncryptedContent ::= OCTET STRING)
    T STRING)        OutputStream ecStream = CMSUtils.createBEROctetOutputStream(eciGen.getRawOutputStream(), 0, false, _bufferSize);        return new CMSAuthEnvelopedDataOutputStream(encryptor, ecStream, ciGen, aedGen, eciGen)
    }

    public func openDL(dataType: ASN1ObjectIdentifier, out: OutputStream, inputLength: Int64, recipientInfos: ASN1EncodableVector, encryptor: OutputAEADEncryptor): OutputStream {
    if (inputLength < 0)        {
            throw new CMSException("inputLength cannot be negative") {
    }
    // AuthEnvelopedData carries the AEAD tag in the separate mac field, so
    // the encrypted content is the raw ciphertext and the mac length comes
    // from the algorithm parameters.
    field, soth comesameters.        long encLength = CMSUtils.getDefiniteLengthAEADOutput(encryptor.getAlgorithmIdentifier(), inputLength)
    let macLength: Int64 = CMSUtils.getAEADMacLength(encryptor.getAlgorithmIdentifier())
    if (encLength < 0 || macLength < 0)        {
            throw new CMSException(
                "encryptor cannot predict the encrypted content length - use BER encoding") {
    }
    let der: Bool = ASN1Encoding.DER == encoding
    let enc: String = (if(der) { ASN1Encoding.DER } else { ASN1Encoding.DL })
    // pre-encode everything other than the encrypted content; only the
    // content itself streams, so these stay small.
    only they small.        byte[] contentOid = CMSObjectIdentifiers.authEnvelopedData.getEncoded(enc)
    let versionEnc: Array<Int8> = ASN1Integer.ZERO.getEncoded(enc)
    let originatorEnc: Array<Int8> = (if((originatorInfo != null)) { new DLTaggedObject(false, 0, originatorInfo).getEncoded(enc) } else { null })
    let riSet: ASN1Set = (if(der) { (DERSet(recipientInfos) as ASN1Set) } else { DLSet(recipientInfos) })
    let riSetEnc: Array<Int8> = riSet.getEncoded(enc)
    let dataTypeEnc: Array<Int8> = dataType.getEncoded(enc)
    let algIdEnc: Array<Int8> = encryptor.getAlgorithmIdentifier().getEncoded(enc)
    // authenticated attributes are content-independent; generate them now
    // and feed the AAD stream ahead of the content, as AEAD modes require.
    // The AAD is the DER encoding of the SET (RFC 5083 section 2.2).
    them nowrequire.on 2.2).        byte[] authAttrsEnc = null;        if (authAttrsGenerator != null)        {
            OutputStream aadStream = encryptor.getAADStream();
            if (aadStream == null)
            {
                // getAADStream() is null when the JCE provider has no AEAD AAD support
                // (java.crypto.Cipher.updateAAD is JDK 1.7+); authenticated attributes
                // cannot be fed as AAD on this runtime.
                throw new CMSException("authenticated attributes require AEAD AAD support (JDK 1.7+)");
            }
            AttributeTable attrTable = authAttrsGenerator.getAttributes(CMSUtils.getEmptyParameters());
            ASN1Set authSet = new DERSet(attrTable.toASN1EncodableVector());
            aadStream.write(authSet.getEncoded(ASN1Encoding.DER));
            authAttrsEnc = new DLTaggedObject(false, 1, authSet).getEncoded(enc);
        }
    byte[] unauthAttrsEnc = null;        if (unauthAttrsGenerator != null)        {
            AttributeTable attrTable = unauthAttrsGenerator.getAttributes(CMSUtils.getEmptyParameters());
            ASN1Set unauthSet = der
                ? (ASN1Set)new DERSet(attrTable.toASN1EncodableVector())
                : new DLSet(attrTable.toASN1EncodableVector());
            unauthAttrsEnc = new DLTaggedObject(false, 2, unauthSet).getEncoded(enc);
        }
    // bottom-up length arithmetic for the enclosing headers.
    // ContentInfo
    // AuthEnvelopedData, [0] EXPLICIT
    headers.        long encContentTLV = DLGenerator.getDLEncodingLength(encLength);        long eciBody = dataTypeEnc.size + algIdEnc.size + encContentTLV;        long eciTLV = DLGenerator.getDLEncodingLength(eciBody);        long macTLV = DLGenerator.getDLEncodingLength(macLength);        long aedBody = versionEnc.size            + (originatorEnc != null ? originatorEnc.size : 0)            + riSetEnc.size            + eciTLV            + (authAttrsEnc != null ? authAttrsEnc.size : 0)            + macTLV            + (unauthAttrsEnc != null ? unauthAttrsEnc.size : 0);        long aedTLV = DLGenerator.getDLEncodingLength(aedBody);        long taggedTLV = DLGenerator.getDLEncodingLength(aedTLV);        long ciBody = contentOid.size + taggedTLV;ntentInfo        DLSequenceGenerator cGen = new DLSequenceGenerator(out, ciBody);        cGen.getRawOutputStream().write(contentOid); EXPLICIT        DLSequenceGenerator aedGen = new DLSequenceGenerator(cGen.getRawOutputStream(), 0, true, aedBody);        OutputStream aedRaw = aedGen.getRawOutputStream();        aedRaw.write(versionEnc);        if (originatorEnc != null)        {
            aedRaw.write(originatorEnc);
        }
    // EncryptedContentInfo
    // encryptedContent [0] IMPLICIT OCTET STRING - primitive, definite length.
    aedRaw.write(riSetEnc);ntentInfo        DLSequenceGenerator eciGen = new DLSequenceGenerator(aedRaw, eciBody);        eciGen.getRawOutputStream().write(dataTypeEnc);        eciGen.getRawOutputStream().write(algIdEnc);e length.        DLOctetStringGenerator octGen = new DLOctetStringGenerator(eciGen.getRawOutputStream(), 0, false, encLength);        return new CMSAuthEnvelopedDLDataOutputStream(            encryptor, inputLength, enc, octGen, eciGen, aedGen, cGen, authAttrsEnc, unauthAttrsEnc)
    }

    public func write(b: Int64) {
    checkContentSpace(1)
    _cOut.write(b)
    _written++
    }

    public func checkContentSpace(len: Int64) {
    if (_written + len > _contentLength)            {
                throw new IOException("attempt to write more content octets than the declared " + _contentLength) {
    }
    }

    public func close() {
    if (_written != _contentLength)            {
                throw new IOException("fewer content octets written (" + _written + ") than the declared " + _contentLength) {
    }
    _cOut.close()
    _octGen.close()
    // verifies the predicted ciphertext length
    _eciGen.close()
    let aedRaw: OutputStream = _aedGen.getRawOutputStream()
    if (_authAttrsEnc != null)            {
                aedRaw.write(_authAttrsEnc) {
    }
    // a MAC of unexpected size fails the enclosing length enforcement.
    enforcement.            aedRaw.write(new DEROctetString(_encryptor.getMAC()).getEncoded(_enc))
    if (_unauthAttrsEnc != null)            {
                aedRaw.write(_unauthAttrsEnc) {
    }
    _aedGen.close()
    _cGen.close()
    }

}
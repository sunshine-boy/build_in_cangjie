// DHKEKGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.kdf.DHKEKGenerator
// 模块: bouncycastle::crypto::agreement::kdf

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::x9::KeySpecificInfo
use bouncycastle::asn1::x9::OtherInfo
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::io::DigestOutputStream
use bouncycastle::util::Exceptions
use bouncycastle::util::Pack
use std::io

class DHKEKGenerator {

    public func init(param: DerivationParameters) {
    let params: DHKDFParameters = (param as DHKDFParameters)
    this.algorithm = params.getAlgorithm()
    this.keySize = params.getKeySize()
    this.z = params.getZ()
    this.extraInfo = params.getExtraInfo()
    }

    public func getDigest(): Digest {
    return digest
    }

    public func generateBytes(out: Array<Int8>, outOff: Int64, len: Int64): Int64 {
    if ((out.size - len) < outOff)        {
            throw new OutputLengthException("output buffer too small") {
    }
    digest.reset()
    let outputLength: Int64 = len
    let digestSize: Int64 = digest.getDigestSize()
    // NOTE: This limit isn't reachable for current array lengths
    y lengths        if (outputLength > ((1L << 32) - 1) * digestSize)        {
            throw new IllegalArgumentException("Output length too large");
        }
    let counter32: Int64 = 0
    let counterOctets: Array<Int8> = Array<Int8>(4)
    let counter: ASN1OctetString = DEROctetString.withContents(counterOctets)
    let keyInfo: KeySpecificInfo = KeySpecificInfo(algorithm, counter)
    let partyAInfo: ASN1OctetString = DEROctetString.withContentsOptional(extraInfo)
    let suppPubInfo: ASN1OctetString = DEROctetString.withContents(Pack.intToBigEndian(keySize))
    let otherInfo: OtherInfo = OtherInfo(keyInfo, partyAInfo, suppPubInfo)
    let digestSink: DigestOutputStream = DigestOutputStream(digest)
    while (len > 0)        {
            digest.update(z, 0, z.size);

            try
            {
                // NOTE: Modify counterOctets in-situ since counter is private to this method
                Pack.intToBigEndian(++counter32, counterOctets);
                otherInfo.encodeTo(digestSink, ASN1Encoding.DER);
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("unable to encode parameter info", e);
            }

            if (len < digestSize)
            {
                byte[] tmp = new byte[digestSize];
                digest.doFinal(tmp, 0);
                Array::copyOf(tmp,  len);
                break;
            }

            digest.doFinal(out, outOff) {
        outOff += digestSize
        len -= digestSize
    }
    return outputLength
    }

}
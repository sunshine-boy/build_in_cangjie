// PGPV3SignatureGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPV3SignatureGenerator
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::MPInteger
use bouncycastle::bcpg::OnePassSignaturePacket
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::SignaturePacket
use bouncycastle::openpgp::operator::PGPContentSigner
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use std::collection
use std::io
use std::math
use std::security

class PGPV3SignatureGenerator {

    public func init(signatureType: Int64, key: PGPPrivateKey) {
    contentSigner = contentSignerBuilder.build(signatureType, key)
    sigOut = contentSigner.getOutputStream()
    sigType = contentSigner.getType()
    lastb = 0
    if (providedKeyAlgorithm >= 0 && providedKeyAlgorithm != contentSigner.getKeyAlgorithm())        {
            throw new PGPException("key algorithm mismatch") {
    }
    }

    public func initSign(signatureType: Int64, key: PGPPrivateKey, random: SecureRandom) {
    init(signatureType, key)
    }

    public func update(b: Int8) {
    if (sigType == PGPSignature.CANONICAL_TEXT_DOCUMENT)        {
            if (b == '\r')
            {
                byteUpdate((byte)'\r');
                byteUpdate((byte)'\n');
            }
            else if (b == '\n')
            {
                if (lastb != '\r')
                {
                    byteUpdate((byte)'\r');
                    byteUpdate((byte)'\n');
                }
            }
            else
            {
                byteUpdate(b) {
        ;
            }
            
            lastb = b
    }
    else        {
            byteUpdate(b);
        }
    }

    public func byteUpdate(b: Int8) {
    try        {
            sigOut.write(b);
        }
    catch (IOException e)        {
            throw new PGPSignatureException("unable to update signature", e);
        }
    }

    public func blockUpdate(block: Array<Int8>, off: Int64, len: Int64) {
    try        {
            sigOut.write(block, off, len);
        }
    catch (IOException e)        {
            throw new PGPSignatureException("unable to update signature", e);
        }
    }

    public func generateOnePassVersion(isNested: Bool): PGPOnePassSignature {
    return new PGPOnePassSignature(new OnePassSignaturePacket(sigType, contentSigner.getHashAlgorithm(), contentSigner.getKeyAlgorithm(), contentSigner.getKeyID(), isNested))
    }

    public func generate(): PGPSignature {
    let creationTime: Int64 = DateTime.now().getTime() / 1000
    let sOut: ByteArrayOutputStream = ByteArrayOutputStream()
    sOut.write(sigType)
    sOut.write((byte)(creationTime >> 24))
    sOut.write((byte)(creationTime >> 16))
    sOut.write((byte)(creationTime >> 8))
    sOut.write((byte)creationTime)
    let hData: Array<Int8> = sOut.toByteArray()
    blockUpdate(hData, 0, hData.size)
    var sigValues: Array<MPInteger>
    // an RSA signature
    if (contentSigner.getKeyAlgorithm() == PublicKeyAlgorithmTags.RSA_SIGN            || contentSigner.getKeyAlgorithm() == PublicKeyAlgorithmTags.RSA_GENERAL)SA signature        {
            sigValues = new MPInteger[1];
            sigValues[0] = new MPInteger(BigInt(1, contentSigner.getSignature())) {
    }
    else        {
            sigValues = PGPUtil.dsaSigToMpi(contentSigner.getSignature());
        }
    let digest: Array<Int8> = contentSigner.getDigest()
    let fingerPrint: Array<Int8> = Array<Int8>(2)
    fingerPrint[0] = digest[0]
    fingerPrint[1] = digest[1]
    return new PGPSignature(new SignaturePacket(3, contentSigner.getType(), contentSigner.getKeyID(), contentSigner.getKeyAlgorithm(), contentSigner.getHashAlgorithm(), creationTime * 1000, fingerPrint, sigValues))
    }

}
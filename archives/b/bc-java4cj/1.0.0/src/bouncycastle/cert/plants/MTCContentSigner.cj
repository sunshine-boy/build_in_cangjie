// MTCContentSigner.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MTCContentSigner
// 模块: bouncycastle::cert::plants

use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::ContentSigner
use bouncycastle::util::Arrays
use std::io

class captures {

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return MTC_SIG_ALG
    }

    public func getOutputStream(): OutputStream {
    tbsBuf.reset()
    return tbsBuf
    }

    public func getSignature(): Array<Int8> {
    try        {
            byte[] subtreeHash = MerkleTreeCertificateValidator.computeSubtreeHash(
                tbsBuf.toByteArray(), inclusionProof, hashFunc);
            MTCSignature sig = cosigner.cosignSubtree(log, subtreeHash);
            return new MTCProof(log, inclusionProof, sig).encode();
        }
    catch (IOException e)        {
            throw new IllegalStateException("MTC content signing failed: " + e.getMessage(), e);
        }
    }

}
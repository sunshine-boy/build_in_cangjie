// MTCSignatureVerifierProvider.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MTCSignatureVerifierProvider
// 模块: bouncycastle::cert::plants

use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::TBSCertificate
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::io

class MTCSignatureVerifierProvider {

    public func hasAssociatedCertificate(): Bool {
    return false
    }

    public func getAssociatedCertificate(): X509CertificateHolder {
    return null
    }

    public func get(verifierAlgorithmIdentifier: AlgorithmIdentifier): ContentVerifier {
    if (ca == null) {
        return verifier
    }
    return CertContentVerifier()
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return MTC_SIG_ALG
    }

    public func getOutputStream(): OutputStream {
    tbsBuf.reset()
    return tbsBuf
    }

    public func verify(expected: Array<Int8>): Bool {
    try            {
                byte[] tbsDer = tbsBuf.toByteArray();
                TBSCertificate tbs = TBSCertificate.getInstance(tbsDer);
                long logNumber = BigIntegers.longValueExact(tbs.getSerialNumber().getValue().shiftRight(48));

                MTCProof proof = new MTCProof(expected);
                MTCLog log = new MTCLog(ca, logNumber, proof.getStart(), proof.getEnd());

                byte[] subtreeHash = MerkleTreeCertificateValidator.computeSubtreeHash(
                    tbsDer, proof.getInclusionProof(), ca.getHashFunc());

                byte[] boundCosignerId = verifier.getCosignerId();
                for (MTCSignature sig : proof.getSignatures())
                {
                    // Only the signature attributed to the wrapped verifier's
                    // cosigner counts; signatures naming any other cosigner_id
                    // are unrecognized and ignored (Section 7.2 step 12), even
                    // if the wrapped key would verify them.
                    if (!Arrays.areEqual(boundCosignerId, sig.getCosignerId()))
                    {
                        continue;
                    }
                    byte[] cosignedMessage = MTCCosignedMessage.encode(
                        log, subtreeHash, sig.getCosignerId());
                    OutputStream sOut = verifier.getOutputStream();
                    sOut.write(cosignedMessage);
                    sOut.close();
                    if (verifier.verify(sig.getSignature()))
                    {
                        return true;
                    }
                }
                return false;
            }
            catch (IOException e)
            {
                throw new IllegalStateException(
                    "MTC certificate verification failed: " + e.getMessage(), e);
            }
    }

}
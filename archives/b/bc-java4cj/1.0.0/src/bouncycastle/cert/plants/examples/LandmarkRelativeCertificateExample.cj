// LandmarkRelativeCertificateExample.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.examples.LandmarkRelativeCertificateExample
// 模块: bouncycastle::cert::plants::examples

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::TBSCertificateLogEntry
use bouncycastle::asn1::x509::Time
use bouncycastle::asn1::x509::Validity
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::plants::LandmarkCertificateManager
use bouncycastle::cert::plants::LandmarkSequence
use bouncycastle::cert::plants::MTCCertAuth
use bouncycastle::cert::plants::MTCLog
use bouncycastle::cert::plants::MTCSignature
use bouncycastle::cert::plants::MerkleTreeCertificateValidator
use bouncycastle::cert::plants::MerkleTreeHash
use bouncycastle::cert::plants::TrustAnchorIDs
use bouncycastle::cert::plants::bc::BcMTCCosigner
use bouncycastle::cert::plants::bc::BcMTCCosignerVerifierProvider
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::generators::Ed25519KeyPairGenerator
use bouncycastle::crypto::params::Ed25519KeyGenerationParameters
use bouncycastle::crypto::util::SubjectPublicKeyInfoFactory
use std::collection
use std::security

class LandmarkRelativeCertificateExample {

    static public func main(args: Array<String>) {
    let random: SecureRandom = SecureRandom()
    // 1. CA identity bundle and cosigner keypair, as in the standalone
    //    example.
    tandaloneexample.        Ed25519KeyPairGenerator gen = new Ed25519KeyPairGenerator()
    gen.init(new Ed25519KeyGenerationParameters(random))
    let caKp: AsymmetricCipherKeyPair = gen.generateKeyPair()
    let ca: MTCCertAuth = new MTCCertAuth(            CA_TRUST_ANCHOR_ID,            new org.bouncycastle.cert.plants.bc.BcSha256MerkleTreeHash(),            MTCObjectIdentifiers.id_alg_mtcProof)
    let hashFunc: MerkleTreeHash = ca.getHashFunc()
    stdout.println("CA trust anchor ID:    " + ca.getDottedCaId())
    // 2. The CA publishes a landmark sequence (Section 6.3.3): landmark 1
    //    at tree size 4, landmark 0 always at size 0. Per Section 4.5 the
    //    interval [0, 4) is covered by the two landmark subtrees [0, 2)
    //    and [2, 4); the EE entry at index 1 lies in the first.
    // 3. The EE's TBSCertificateLogEntry (Section 5.2.1) — the log-entry
    //    form of the certificate, with the SubjectPublicKeyInfo replaced
    //    by its algorithm and hash.
    // 4. The issuance log: four entries, the EE's at index 1. The
    //    inclusion proof does not affect the TBSCertificate, so the EE's
    andmark 1 4.5 thes [0, 2)e first.        LandmarkSequence landmarks = LandmarkSequence.parse("1 1\n4\n0\n");        long[] landmarkSubtree = landmarks.activeLandmarkSubtrees().get(0);        long start = landmarkSubtree[0];     // 0        long end = landmarkSubtree[1];       // 2        MTCLog landmark = new MTCLog(ca, LOG_NUMBER, start, end);        stdout.println("Landmark subtree:      [" + start + ", " + end + ") of log "            + TrustAnchorIDs.toDottedDecimal(landmark.getLogId()));log-entryreplacednd hash.        AsymmetricCipherKeyPair eeKp = gen.generateKeyPair();        SubjectPublicKeyInfo eeSpki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(eeKp.getPublic());        long now = time();        TBSCertificateLogEntry tbsEntry = new TBSCertificateLogEntry(            new ASN1Integer(0),            ca.issuerName(),            new Validity(new Time(new Date(now)), new Time(new Date(now + 24L * 60 * 60 * 1000))),            new X500Name("CN=mtc-landmark-example-ee"),            eeSpki.getAlgorithm(),            new DEROctetString(hashFunc.hashRaw(eeSpki.getEncoded(ASN1Encoding.DER))),            null, null, null);ex 1. Thethe EE's
        //    leaf hash can be derived from a first pass with an empty proof;
        //    the certificate is then rebuilt with the real proof.
        long index = 1;
        X509CertificateHolder pass1 = LandmarkCertificateManager.buildLandmarkCertificate(
            landmark, index, tbsEntry, eeSpki, Collections.<byte[]>emptyList());
        byte[] entryHash = MerkleTreeCertificateValidator.computeEntryHash(pass1, hashFunc);

        byte[] leaf0 = hashFunc.hashLeaf("entry-0".getBytes());
        byte[] leaf2 = hashFunc.hashLeaf("entry-2".getBytes());
        byte[] leaf3 = hashFunc.hashLeaf("entry-3".getBytes());
        byte[] landmarkHash = hashFunc.hashNode(leaf0, entryHash);     // MTH(D[0:2])
        byte[] node23 = hashFunc.hashNode(leaf2, leaf3);               // MTH(D[2:4])
        byte[] checkpointRoot = hashFunc.hashNode(landmarkHash, node23); // MTH(D[0:4])

        // Inclusion proof for index 1 in the landmark subtree [0, 2): the
        // single sibling leaf 0, combined on the left.
        List<byte[]> inclusionProof = Collections.singletonList(leaf0);

        X509CertificateHolder cert = LandmarkCertificateManager.buildLandmarkCertificate(
            landmark, index, tbsEntry, eeSpki, inclusionProof);
        stdout.println("Cert encoded length:   " + cert.getEncoded().length
            + " bytes (no signatures in the MTCProof)");

        // 5. Relying-party update channel (Section 7.4). The CA cosigner signs
        //    the reference checkpoint [0, 4); the landmark subtree [0, 2) is
        //    then related to it with a subtree consistency proof (Section 4.4)
        //    — here the single node MTH(D[2:4]).
        BcMTCCosignerVerifierProvider cosigners = new BcMTCCosignerVerifierProvider.Builder()
            .addCosigner(ca.getCaId(), caKp.getPublic())
            .build();
        LandmarkCertificateManager.TrustedSubtreeManager manager =
            new LandmarkCertificateManager.TrustedSubtreeManager(
                landmark.getLogId(), hashFunc, cosigners, /*minCosignaturesForCheckpoint=*/ 1);

        MTCLog checkpointWindow = new MTCLog(ca, LOG_NUMBER, 0, 4);
        MTCSignature checkpointSig = new BcMTCCosigner(ca.getCaId(), caKp.getPrivate())
            .cosignSubtree(checkpointWindow, checkpointRoot);
        boolean accepted = manager.addLandmarkSubtree(
            start, end, landmarkHash,
            new LandmarkCertificateManager.TrustedSubtreeManager.Checkpoint(4, checkpointRoot),
            Collections.singletonList(node23),
            Collections.singletonList(checkpointSig));
        stdout.println("Landmark accepted:     " + accepted);

        // 6. Validation (Section 7.2 step 11): the trusted subtree is matched
        //    on (log_number, start, end) and the hashes compared. The cosigner
        //    provider plays no role on this path.
        MerkleTreeCertificateValidator.ValidationParams params =
            new MerkleTreeCertificateValidator.ValidationParams(
                cosigners,
                hashFunc,
                Collections.singletonList(
                    manager.getTrustedSubtrees().get(0).toTrustedSubtree(LOG_NUMBER)),
                Collections.<MerkleTreeCertificateValidator.RevokedRange>emptyList(),
                /*minCosignatures=*/ 1);

        boolean valid = MerkleTreeCertificateValidator.validateCertificate(cert, params);
        stdout.println("Validation result:     " + (valid ? "PASS" : "FAIL"))
    }

}
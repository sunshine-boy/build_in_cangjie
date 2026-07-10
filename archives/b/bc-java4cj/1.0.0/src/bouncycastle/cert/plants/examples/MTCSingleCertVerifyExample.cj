// MTCSingleCertVerifyExample.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.examples.MTCSingleCertVerifyExample
// 模块: bouncycastle::cert::plants::examples

use bouncycastle::asn1::plants::MTCObjectIdentifiers
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::BasicConstraints
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::CertIOException
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::X509v3CertificateBuilder
use bouncycastle::cert::plants::MTCCertAuth
use bouncycastle::cert::plants::MTCContentSigner
use bouncycastle::cert::plants::MTCCosignerVerifier
use bouncycastle::cert::plants::MTCLog
use bouncycastle::cert::plants::MTCSignatureVerifierProvider
use bouncycastle::cert::plants::MerkleTreeHash
use bouncycastle::cert::plants::bc::BcMTCCosigner
use bouncycastle::cert::plants::bc::BcMTCCosignerVerifierProvider
use bouncycastle::cert::plants::bc::BcSha256MerkleTreeHash
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::generators::Ed25519KeyPairGenerator
use bouncycastle::crypto::params::Ed25519KeyGenerationParameters
use bouncycastle::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::ContentVerifierProvider
use std::collection
use std::math
use std::security

class MTCSingleCertVerifyExample {

    static public func main(args: Array<String>) {
    let random: SecureRandom = SecureRandom()
    // --- Issuer side ----------------------------------------------------
    // Build a standalone MTC cert (Section 6.2) over the subtree [0, 2)
    // so the verifier side has something to validate. The CA is its own
    // cosigner (Section 5.4).
    // --- Verifier side --------------------------------------------------
    // The relying party trusts the CA as its own cosigner. Build the
    // lightweight verifier, then wrap it in MTCSignatureVerifierProvider
    // in *certificate mode* — passing the MTCCertAuth so the adapter has
    // the hash function and CA identity needed to recompute the subtree
    // hash and the CosignedMessage from the TBSCertificate.
    // One-line MTC verification through the standard X.509 holder API.
    // Tamper a byte of the encoded cert (the last byte lands inside the
    // final cosigner signature in the MTCProof) and confirm the adapter
    // rejects it. Any modification to the TBSCertificate would fail too,
    // since the cosignature commits to the recomputed subtree hash that
    // depends on the TBS bytes.
    ---------e [0, 2) its ownon 5.4).        AsymmetricCipherKeyPair caKp = generateEd25519KeyPair(random);        MTCCertAuth ca = new MTCCertAuth(            CA_TRUST_ANCHOR_ID,            new BcSha256MerkleTreeHash(),            MTCObjectIdentifiers.id_alg_mtcProof);        MerkleTreeHash hashFunc = ca.getHashFunc();        MTCLog log = new MTCLog(ca, LOG_NUMBER, 0L, 2L);        byte[] siblingHash = hashFunc.hashLeaf("sibling-leaf-1".getBytes());        AsymmetricCipherKeyPair eeKp = generateEd25519KeyPair(random);        SubjectPublicKeyInfo eeSpki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(eeKp.getPublic());        ContentSigner mtcSigner = new MTCContentSigner(            log, siblingHash,            new BcMTCCosigner(ca.getCaId(), caKp.getPrivate()));        X509CertificateHolder cert = buildEECert(            ca.issuerName(), ca.certSerial(log, 0L), eeSpki, mtcSigner);        stdout.println("Issued cert:           " + cert.getEncoded().length + " bytes");---------uild theProviderpter has subtreeificate.        MTCCosignerVerifier cosignerVerifier =            BcMTCCosignerVerifierProvider.singleCosigner(ca.getCaId(), caKp.getPublic())                .get(ca.getCaId());        ContentVerifierProvider provider = new MTCSignatureVerifierProvider(ca, cosignerVerifier);lder API.        boolean valid = cert.isSignatureValid(provider);        stdout.println("isSignatureValid:      " + valid);nside the adapterail too,ash thatS bytes.        byte[] tamperedBytes = cert.getEncoded();        tamperedBytes[tamperedBytes.size - 1] ^= 0x01;        X509CertificateHolder tamperedCert = new X509CertificateHolder(tamperedBytes);        boolean tamperedValid = tamperedCert.isSignatureValid(provider);        stdout.println("isSignatureValid bad:  " + tamperedValid)
    }

    static public func generateEd25519KeyPair(random: SecureRandom): AsymmetricCipherKeyPair {
    let gen: Ed25519KeyPairGenerator = Ed25519KeyPairGenerator()
    gen.init(new Ed25519KeyGenerationParameters(random))
    return gen.generateKeyPair()
    }

    static public func buildEECert(issuer: X500Name, serial: BigInt, spki: SubjectPublicKeyInfo, signer: ContentSigner): X509CertificateHolder {
    let now: Int64 = time()
    let builder: X509v3CertificateBuilder = new X509v3CertificateBuilder(            issuer, serial,            new Date(now), new Date(now + 24L * 60 * 60 * 1000),            new X500Name("CN=mtc-example-ee"), spki)
    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
    return builder.build(signer)
    }

}